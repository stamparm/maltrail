FROM python:3.12-alpine
COPY server.py review.html review.css review.js /app/
RUN mkdir /data && chown 10001:10001 /data
USER 10001:10001
VOLUME /data
# sqlite sorts on disk, not in the memory a tmpfs takes
ENV SQLITE_TMPDIR=/data
HEALTHCHECK --interval=10s --timeout=5s CMD ["python3", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/v1/status', timeout=4)"]
CMD ["python3", "-B", "/app/server.py", "/data"]
