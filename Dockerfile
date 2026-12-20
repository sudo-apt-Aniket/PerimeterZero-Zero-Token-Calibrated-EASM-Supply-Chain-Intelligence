# --- build the dashboard
FROM node:20-alpine AS web
WORKDIR /app/frontend
COPY frontend/package*.json ./
RUN npm ci --no-audit --no-fund
COPY frontend/ ./
RUN npm run build

# --- runtime
FROM python:3.11-slim
WORKDIR /app
COPY backend/requirements.txt backend/requirements.txt
RUN pip install --no-cache-dir -r backend/requirements.txt
COPY backend/ backend/
COPY scope.yaml .env.example ./
COPY --from=web /app/frontend/dist frontend/dist
COPY frontend/public/data frontend/public/data
WORKDIR /app/backend
EXPOSE 8000
ENTRYPOINT ["python", "-m", "pz"]
CMD ["serve", "--host", "0.0.0.0", "--port", "8000"]
