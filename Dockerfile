FROM python:3.11-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
ENV SENTINELINTEL_DB=/app/data/sentinelintel.db
RUN mkdir -p /app/data /app/reports
EXPOSE 8000
CMD ["uvicorn","sentinelintel.api:app","--host","0.0.0.0","--port","8000"]
