# Deliberately poor Dockerfile — smoke-test material for hadolint/checkov/trivy.
FROM python:3.9

# No version pinning, apt cache left behind, running as root.
RUN apt-get update && apt-get install -y curl sudo netcat

ADD . /app
WORKDIR /app

RUN pip install -r requirements.txt

# Secret baked into the image layer.
ENV API_TOKEN=xoxb-123456789012-1234567890123-AbCdEfGhIjKlMnOpQrStUvWx

EXPOSE 22 5000
CMD python src/app.py
