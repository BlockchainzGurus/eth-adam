# zk-notary stub: Python 3.12 (Notary MPC-TLS locale su oracle-net, implementazione completa in Track 1)
FROM python:3.12-slim

WORKDIR /app
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY app ./app
COPY entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod 755 /usr/local/bin/entrypoint.sh && \
    useradd --create-home --uid 10001 --shell /usr/sbin/nologin notary
USER notary

EXPOSE 8443
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
