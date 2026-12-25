FROM python:3.12-alpine
COPY server.py /server.py
RUN mkdir /data && chown 10001:10001 /data
USER 10001:10001
VOLUME /data
HEALTHCHECK --interval=10s --timeout=5s CMD ["python3", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/v1/status', timeout=4)"]
CMD ["python3", "-B", "/server.py", "/data/community.sqlite"]
