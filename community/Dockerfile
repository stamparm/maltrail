# built from the root of the repository: docker build -f community/Dockerfile .
FROM python:3.12-alpine
COPY core/provenance.py community/server.py community/review.html community/review.css community/review.js html/images/mlogo.svg data/ip2cc.csv.gz data/ip2cc6.csv.gz /app/
RUN mkdir /data && chown 10001:10001 /data
USER 10001:10001
VOLUME /data
# sqlite sorts on disk, not in the memory a tmpfs takes
ENV SQLITE_TMPDIR=/data
HEALTHCHECK --interval=10s --timeout=5s CMD ["python3", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/v1/status', timeout=4)"]
CMD ["python3", "-B", "/app/server.py", "/data"]
