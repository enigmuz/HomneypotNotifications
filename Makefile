.PHONY: help up down restart logs ps test-email parse test

help:            ## show this help
	@grep -E '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN{FS=":.*?## "}{printf "  \033[36m%-12s\033[0m %s\n",$$1,$$2}'

up:              ## build and start in the background
	docker compose up -d --build

down:            ## stop everything
	docker compose down

restart:         ## rebuild + restart sentinel
	docker compose up -d --build sentinel

logs:            ## follow sentinel's live console (attacker feed)
	docker compose logs -f --tail=100 sentinel

ps:              ## container status
	docker compose ps

test-email:      ## send a sample alert email through Resend
	docker compose run --rm sentinel test-email

parse:           ## check how existing beelzebub logs are parsed
	docker logs $$(docker ps -q --filter label=com.docker.compose.service=beelzebub | head -n1) 2>&1 \
	  | tail -n 500 | docker compose run --rm -T sentinel parse

test:            ## run unit tests locally
	python -m pytest -q
