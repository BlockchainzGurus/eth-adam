# zk-prover v1: Python 3.12 (TLSNotary MPC-TLS locale verso zk-notary su oracle-net)
FROM python:3.12-slim

WORKDIR /app
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY app ./app
COPY entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod 755 /usr/local/bin/entrypoint.sh && \
    useradd --create-home --uid 10001 --shell /usr/sbin/nologin prover
USER prover

EXPOSE 8443
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
