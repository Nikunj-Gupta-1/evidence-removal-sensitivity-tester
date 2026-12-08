FROM python:3.11-slim
WORKDIR /app
COPY requirements.txt .
# Notice: Dockerfile overrides flask to 2.2.5, creating a version conflict with requirements.txt (2.2.2)
RUN pip install --no-cache-dir flask==2.2.5
CMD ["python", "app.py"]
