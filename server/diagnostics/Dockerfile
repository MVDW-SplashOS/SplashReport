# SplashOS diagnostics (app.py): standard-library Python, nothing else.
FROM python:3.13-alpine
RUN adduser -D -H -u 10001 diag && mkdir /data && chown diag /data
COPY app.py /app/app.py
USER diag
VOLUME /data
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s CMD wget -qO- http://127.0.0.1:8080/health || exit 1
CMD ["python3", "-u", "/app/app.py"]
