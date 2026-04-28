FROM python:3.12-slim

RUN pip install --no-cache-dir dnspython

COPY spoofcheck.py /spoofcheck.py
RUN chmod +x /spoofcheck.py

ENTRYPOINT ["python3", "/spoofcheck.py"]
