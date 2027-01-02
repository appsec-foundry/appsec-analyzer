# Test target for the Verifier's end-to-end runs; never expose it. The mirror avoids Docker Hub's pull limit.
FROM mirror.gcr.io/library/python:3.12-slim
WORKDIR /app
COPY app.py .
USER 65534:65534
ENV VARIANT=vulnerable HOST=127.0.0.1 PORT=8081
CMD ["python", "-u", "app.py"]
