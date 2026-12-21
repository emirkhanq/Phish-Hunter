# Phish-Hunter website (defence demo).
# Build:  docker build -t phish-hunter .
# Run:    docker run -p 5000:5000 phish-hunter   ->  http://localhost:5000
FROM python:3.14-slim

WORKDIR /app

# Install Python dependencies first so the layer is cached.
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy the application code (see .dockerignore for what is excluded).
COPY . .

# Serve on all interfaces inside the container.
ENV HOST=0.0.0.0 PORT=5000
EXPOSE 5000

CMD ["python", "app.py"]
