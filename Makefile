DEV = docker compose -f docker-compose.yml -f docker-compose.dev.yml

.PHONY: help up down dev logs ps shell test clean

help:
	@echo "make up     Build and start Aegis at http://localhost"
	@echo "make dev    Start with hot reload at http://localhost:5173"
	@echo "make down   Stop the containers"
	@echo "make logs   Follow the logs"
	@echo "make ps     Show container status"
	@echo "make shell  Open a shell in the backend container"
	@echo "make test   Run the backend security tests"
	@echo "make clean  Stop and DELETE all Aegis data, including accounts"

up:
	docker compose up --build -d

down:
	docker compose down

dev:
	$(DEV) up --build

logs:
	docker compose logs -f

ps:
	docker compose ps

shell:
	docker compose exec backend bash

test:
	python -m pytest backend/tests

clean:
	docker compose down -v
