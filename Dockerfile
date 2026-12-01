FROM python:3.12-slim

# Crea un utente non privilegiato per eseguire l'honeypot in sicurezza
RUN useradd -m -u 1000 honeypot

WORKDIR /app
COPY honeypot.py /app/honeypot.py
RUN mkdir -p /app/logs && chown -R honeypot:honeypot /app

USER honeypot

EXPOSE 2323

# -u disabilita il buffering di Python così vedi subito i log con "docker logs"
CMD ["python3", "-u", "honeypot.py"]
