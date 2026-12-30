# KubeProof in one container: the website and the API on one address.
#
#   docker build -t kubeproof .
#   docker run -p 8000:8000 -e SECRET_KEY=change-me -e PRODUCTION=1 -e ALLOW_NO_SIGN_IN=1 \
#     -e SECURE_SSL_REDIRECT=0 -e ALLOWED_HOSTS=localhost kubeproof
#
# Sign-in turns on by itself when the SSOJET_* variables are set. Without them the site stays open.

FROM node:26-slim AS site
WORKDIR /site
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY frontend/ ./
ARG VITE_AUTH=true
ENV VITE_API_URL=/api VITE_USE_MOCK=false VITE_AUTH=${VITE_AUTH}
RUN npm run build

FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 FRONTEND_DIST=/app/site
WORKDIR /app
COPY backend/requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt
COPY backend/ ./
COPY --from=site /site/dist ./site
RUN useradd --create-home kubeproof && chown -R kubeproof /app
USER kubeproof
EXPOSE 8000
# createcachetable: rate limits and agent replay protection are shared by every worker through the database
CMD ["sh", "-c", "python manage.py migrate --noinput && python manage.py createcachetable && exec gunicorn config.wsgi --bind 0.0.0.0:${PORT:-8000} --workers 2 --access-logfile -"]
