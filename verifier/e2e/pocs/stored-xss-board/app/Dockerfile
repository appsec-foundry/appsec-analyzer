# Test target for the Verifier's end-to-end runs; never expose it. The mirror avoids Docker Hub's pull limit.
FROM mirror.gcr.io/library/python:3.12-slim
WORKDIR /app
RUN pip install --no-cache-dir flask==3.1.2
COPY . .
USER 65534:65534
ENV VARIANT=vulnerable PORT=8083
CMD ["python", "-u", "app.py"]
