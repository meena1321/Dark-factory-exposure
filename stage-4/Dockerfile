FROM python:3.12-alpine

WORKDIR /app
RUN mkdir -p /app/data

COPY validation.py store.py dashboard.py planner.py engine.py app.py ./

ENV PORT=8080
ENV DATA_DIR=/app/data
EXPOSE 8080

CMD ["python", "-u", "app.py"]
