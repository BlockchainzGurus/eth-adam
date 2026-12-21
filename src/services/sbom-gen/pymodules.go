package main

import "strings"

// stdlibModules is sys.stdlib_module_names of Python 3.12.
var stdlibModules = func() map[string]bool {
	names := map[string]bool{}
	for _, name := range strings.Fields(`
		__future__ _abc _aix_support _ast _asyncio _bisect _blake2 _bz2 _codecs _codecs_cn _codecs_hk
		_codecs_iso2022 _codecs_jp _codecs_kr _codecs_tw _collections _collections_abc _compat_pickle
		_compression _contextvars _crypt _csv _ctypes _curses _curses_panel _datetime _dbm _decimal _elementtree
		_frozen_importlib _frozen_importlib_external _functools _gdbm _hashlib _heapq _imp _io _json _locale
		_lsprof _lzma _markupbase _md5 _msi _multibytecodec _multiprocessing _opcode _operator _osx_support
		_overlapped _pickle _posixshmem _posixsubprocess _py_abc _pydatetime _pydecimal _pyio _pylong _queue
		_random _scproxy _sha1 _sha2 _sha3 _signal _sitebuiltins _socket _sqlite3 _sre _ssl _stat _statistics
		_string _strptime _struct _symtable _thread _threading_local _tkinter _tokenize _tracemalloc _typing
		_uuid _warnings _weakref _weakrefset _winapi _wmi _zoneinfo abc aifc antigravity argparse array ast
		asyncio atexit audioop base64 bdb binascii bisect builtins bz2 cProfile calendar cgi cgitb chunk cmath
		cmd code codecs codeop collections colorsys compileall concurrent configparser contextlib contextvars
		copy copyreg crypt csv ctypes curses dataclasses datetime dbm decimal difflib dis doctest email encodings
		ensurepip enum errno faulthandler fcntl filecmp fileinput fnmatch fractions ftplib functools gc
		genericpath getopt getpass gettext glob graphlib grp gzip hashlib heapq hmac html http idlelib imaplib
		imghdr importlib inspect io ipaddress itertools json keyword lib2to3 linecache locale logging lzma
		mailbox mailcap marshal math mimetypes mmap modulefinder msilib msvcrt multiprocessing netrc nis nntplib
		nt ntpath nturl2path numbers opcode operator optparse os ossaudiodev pathlib pdb pickle pickletools pipes
		pkgutil platform plistlib poplib posix posixpath pprint profile pstats pty pwd py_compile pyclbr pydoc
		pydoc_data pyexpat queue quopri random re readline reprlib resource rlcompleter runpy sched secrets
		select selectors shelve shlex shutil signal site smtplib sndhdr socket socketserver spwd sqlite3
		sre_compile sre_constants sre_parse ssl stat statistics string stringprep struct subprocess sunau
		symtable sys sysconfig syslog tabnanny tarfile telnetlib tempfile termios textwrap this threading time
		timeit tkinter token tokenize tomllib trace traceback tracemalloc tty turtle turtledemo types typing
		unicodedata unittest urllib uu uuid venv warnings wave weakref webbrowser winreg winsound wsgiref xdrlib
		xml xmlrpc zipapp zipfile zipimport zlib zoneinfo`) {
		names[name] = true
	}
	return names
}()

// importAliases lists the distributions whose import name differs from their own.
var importAliases = map[string][]string{
	"Bio":            {"biopython"},
	"Crypto":         {"pycryptodome", "pycrypto"},
	"Cryptodome":     {"pycryptodomex"},
	"Levenshtein":    {"python-levenshtein"},
	"MySQLdb":        {"mysqlclient"},
	"OpenGL":         {"pyopengl"},
	"OpenSSL":        {"pyopenssl"},
	"PIL":            {"pillow"},
	"_pytest":        {"pytest"},
	"attr":           {"attrs"},
	"bs4":            {"beautifulsoup4"},
	"corsheaders":    {"django-cors-headers"},
	"cv2":            {"opencv-python", "opencv-python-headless", "opencv-contrib-python"},
	"dateutil":       {"python-dateutil"},
	"discord":        {"discord-py"},
	"docx":           {"python-docx"},
	"dotenv":         {"python-dotenv"},
	"environ":        {"django-environ"},
	"faiss":          {"faiss-cpu", "faiss-gpu"},
	"fitz":           {"pymupdf"},
	"flask_cors":     {"flask-cors"},
	"gi":             {"pygobject"},
	"git":            {"gitpython"},
	"github":         {"pygithub"},
	"grpc":           {"grpcio"},
	"grpc_tools":     {"grpcio-tools"},
	"jose":           {"python-jose"},
	"jwcrypto":       {"jwcrypto"},
	"jwt":            {"pyjwt"},
	"kafka":          {"kafka-python"},
	"ldap":           {"python-ldap"},
	"magic":          {"python-magic"},
	"markdown_it":    {"markdown-it-py"},
	"mpl_toolkits":   {"matplotlib"},
	"multipart":      {"python-multipart"},
	"nacl":           {"pynacl"},
	"pkg_resources":  {"setuptools"},
	"pptx":           {"python-pptx"},
	"psycopg2":       {"psycopg2-binary"},
	"pythoncom":      {"pywin32"},
	"rest_framework": {"djangorestframework"},
	"serial":         {"pyserial"},
	"skimage":        {"scikit-image"},
	"sklearn":        {"scikit-learn"},
	"slugify":        {"python-slugify"},
	"snowflake":      {"snowflake-connector-python"},
	"socks":          {"pysocks"},
	"telegram":       {"python-telegram-bot"},
	"usb":            {"pyusb"},
	"win32api":       {"pywin32"},
	"win32con":       {"pywin32"},
	"wx":             {"wxpython"},
	"yaml":           {"pyyaml"},
	"zmq":            {"pyzmq"},
}

// namespacePackages are provided by many distributions named "<namespace>-...".
var namespacePackages = []string{"azure", "google", "opentelemetry", "ruamel", "sphinxcontrib", "zope"}
