FROM python:3-slim

COPY requirements.txt /
RUN python -m pip install --no-cache-dir -r /requirements.txt

COPY check_pve.py check_pbs.py /

CMD ["tail", "-f", "/dev/null"]
