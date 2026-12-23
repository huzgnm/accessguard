# API, dashboard, collectors and evaluation tools. The Go gateway runs outside Docker.
FROM node:22-slim AS ui
WORKDIR /src
COPY dashboard/package.json dashboard/package-lock.json ./
RUN npm ci --no-fund --no-audit
COPY dashboard/ ./
RUN npm run build

FROM python:3.13-slim
WORKDIR /app
COPY backend/requirements.txt ./backend/
RUN pip install --no-cache-dir -r backend/requirements.txt
COPY backend/accessguard ./backend/accessguard
COPY agent ./agent
COPY evaluation ./evaluation
COPY --from=ui /src/dist ./dashboard/dist
RUN useradd --system --uid 10001 kemshield \
 && mkdir -p /state /logs && chown kemshield /state /logs
USER kemshield
ENV KEM_RUNTIME=/state PYTHONUNBUFFERED=1
EXPOSE 8765
CMD ["python", "-m", "uvicorn", "accessguard.main:app", "--app-dir", "backend", "--host", "0.0.0.0", "--port", "8765", "--no-access-log"]
