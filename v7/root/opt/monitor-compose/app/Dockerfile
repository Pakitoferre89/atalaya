FROM python:3.13-slim-trixie
COPY wheels/ /wheels/
RUN pip install --no-cache-dir --no-index --find-links=/wheels cryptography==46.0.7
WORKDIR /app
COPY *.py ./
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
USER 10001:10001
