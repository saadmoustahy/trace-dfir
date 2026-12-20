FROM python:3.12-slim
WORKDIR /app
COPY agent.py analyse.py enquete.py serveur.py scenario.csv index.html app.js style.css .
USER 10001:10001
CMD ["python", "-B", "agent.py"]
