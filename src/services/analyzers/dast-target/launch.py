"""Imports the web application of a repository and serves it on loopback.

usage: launch.py <root> <file> <object or ""> <host:port>
Descriptor 3 receives one JSON line: {"framework", "routes"} or {"error"}. After the import this process belongs to
untrusted code: whatever it reports is a hint for the crawler and never decides a verdict.
"""
import importlib
import importlib.util
import inspect
import json
import os
import re
import sys

DEFAULT_OBJECTS = ("app", "application")
FACTORY = "create_app"
MAX_ROUTES = 100


class NotAnApp(Exception):
    pass


def report(**fields):
    with os.fdopen(3, "w") as f:
        f.write(json.dumps(fields) + "\n")


def load(root, rel):
    """Imports the file under its dotted name when it belongs to a package, as `python -m` would."""
    path = os.path.join(root, rel)
    name, base = os.path.splitext(os.path.basename(path))[0], os.path.dirname(path)
    in_package = False
    while base != root and os.path.isfile(os.path.join(base, "__init__.py")):
        name, base, in_package = os.path.basename(base) + "." + name, os.path.dirname(base), True
    sys.path[:0] = [base] if base == root else [base, root]
    if in_package:
        return importlib.import_module(name)
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def kind(obj):
    if inspect.isclass(obj) or not callable(obj):
        return None
    if inspect.iscoroutinefunction(obj) or inspect.iscoroutinefunction(type(obj).__call__):
        return "asgi"
    try:
        inspect.signature(obj).bind(None, None)
    except (TypeError, ValueError):
        return None
    return "wsgi"


def find(module, wanted):
    for name in (wanted,) if wanted else DEFAULT_OBJECTS + (FACTORY,):
        obj = getattr(module, name, None)
        if obj is None:
            continue
        if kind(obj) is None and inspect.isfunction(obj):
            obj = obj()
        if kind(obj):
            return obj, kind(obj)
    raise NotAnApp("nessuna applicazione WSGI o ASGI con nome " + (wanted or "app, application o create_app()"))


def routes(app):
    found = []
    try:
        if hasattr(app, "url_map"):  # Flask
            for rule in app.url_map.iter_rules():
                if "GET" in rule.methods and rule.endpoint != "static":
                    found.append(re.sub(r"<(?:[^<>:]+:)?[^<>]+>", "1", rule.rule))
        else:  # Starlette, FastAPI
            for route in getattr(app, "routes", []):
                if "GET" in (getattr(route, "methods", None) or ()):
                    found.append(re.sub(r"{[^{}]+}", "1", route.path))
    except Exception:
        pass
    return [str(r) for r in found[:MAX_ROUTES]]


def serve_wsgi(app, address):
    from gunicorn.app.base import BaseApplication

    class Server(BaseApplication):
        def load_config(self):
            for key, value in {
                "bind": address, "workers": 1, "worker_class": "gthread", "threads": 8, "timeout": 60,
                "worker_tmp_dir": os.environ["TMPDIR"], "loglevel": "critical", "control_socket_disable": True,
            }.items():
                self.cfg.set(key, value)

        def load(self):
            return app

    Server().run()


def serve_asgi(app, address):
    import uvicorn

    host, port = address.split(":")
    uvicorn.run(app, host=host, port=int(port), log_level="critical", access_log=False)


def main():
    root, rel, wanted, address = sys.argv[1:5]
    root = os.path.realpath(root)
    os.set_inheritable(3, False)
    sys.argv = [os.path.join(root, rel)]
    try:
        app, interface = find(load(root, rel), wanted)
    except ModuleNotFoundError as e:
        report(error=f"modulo non presente nella sandbox: {e.name}")
        return 1
    except NotAnApp as e:
        report(error=str(e))
        return 1
    except BaseException as e:  # SystemExit included
        report(error=f"{type(e).__name__} durante l'import di {rel}: {e}")
        return 1
    report(framework=f"{type(app).__module__.split('.')[0]} ({interface})", routes=routes(app))
    (serve_asgi if interface == "asgi" else serve_wsgi)(app, address)
    return 0


sys.exit(main())
