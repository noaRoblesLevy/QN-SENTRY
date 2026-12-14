# Internal-only pivot target (#99). Never published; see docker-compose.vuln.yml.
FROM python:3.13.15-alpine3.24

ENV PYTHONUNBUFFERED=1
WORKDIR /app
COPY app.py .

USER nobody
EXPOSE 8000
CMD ["python", "app.py"]
