FROM python:3.11-slim

WORKDIR /nac

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY nac.py .

RUN mkdir -p logs exports

VOLUME ["/nac/logs", "/nac/exports"]

ENTRYPOINT ["python", "nac.py"]
CMD ["help"]
