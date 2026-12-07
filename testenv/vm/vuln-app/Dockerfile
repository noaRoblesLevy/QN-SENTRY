# Intentionally vulnerable lab target (#99). Lab-only, see README.md.
FROM python:3.13.15-alpine3.24

ENV PYTHONUNBUFFERED=1
WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app.py .

EXPOSE 8000
# gunicorn would hide errors; the plain Flask server is fine for a lab target and shows the
# SQL errors a scanner relies on.
CMD ["python", "app.py"]
