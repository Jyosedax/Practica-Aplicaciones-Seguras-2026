FROM python:3.12-slim

RUN apt-get update && \
    apt-get install -y --no-install-recommends --only-upgrade \
    libc-bin=2.41-12+deb13u6 \
    libc6=2.41-12+deb13u6 \
    libssl3t64=3.5.10-1~deb13u1 \
    openssl=3.5.10-1~deb13u1 \
    openssl-provider-legacy=3.5.10-1~deb13u1 \
    libzstd1=1.5.7+dfsg-1+deb13u1 \
    login.defs=1:4.17.5-0+deb13u1 \
    passwd=1:4.17.5-0+deb13u1 && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

COPY requirements.txt .

RUN pip install --no-cache-dir --only-binary=:all: --require-hashes -r requirements.txt

RUN groupadd --system --gid 10001 app && \
    useradd --system --uid 10001 --gid 10001 --no-log-init app

COPY app/ ./app/

USER app

EXPOSE 8000

CMD ["python", "-m", "uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
