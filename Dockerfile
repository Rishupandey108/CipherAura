FROM python:3.10-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app.py config.py database.py security.py storage.py password_reset.py ./
COPY database ./database
COPY static ./static
ENV DB_ENGINE=mysql STORAGE_MODE=minio BIND_ADDRESS=0.0.0.0
EXPOSE 5000
CMD ["python","app.py"]
