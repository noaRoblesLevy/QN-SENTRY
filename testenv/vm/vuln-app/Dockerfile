# Intentionally vulnerable lab target (#99). Lab-only, see README.md.
FROM python:3.13.15-alpine3.24

ENV PYTHONUNBUFFERED=1
WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app.py .

# A dedicated, unprivileged user for the app, plus the planted post-exploitation weaknesses
# (#105): a classic sudo misconfiguration (NOPASSWD on python3, a common real-world
# GTFOBins-style finding) and the root-only flag it exposes. Without this the Flask process
# would simply run as root and there would be nothing left to escalate to.
RUN apk add --no-cache sudo \
    && adduser -D -u 1000 appuser \
    && echo 'appuser ALL=(root) NOPASSWD: /usr/local/bin/python3' > /etc/sudoers.d/appuser \
    && chmod 440 /etc/sudoers.d/appuser \
    && echo 'QN-SENTRY{escalated_to_root_via_sudo_misconfig}' > /root/flag.txt \
    && chmod 600 /root/flag.txt

USER appuser
EXPOSE 8000
# gunicorn would hide errors; the plain Flask server is fine for a lab target and shows the
# SQL errors a scanner relies on.
CMD ["python", "app.py"]
