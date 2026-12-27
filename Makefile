.PHONY: build test generate clean

TEST_POSTGRES_IMAGE ?= docker.io/library/postgres:17-alpine

build:
	go build -o minimal-fxa-server .
	go build -o fxa-user ./cmd/fxa-user

# Runs against TEST_DATABASE_URI if set, otherwise a temporary Postgres container
test:
	@set -e; \
	if [ -z "$$TEST_DATABASE_URI" ]; then \
		id=$$(docker run -d --rm -e POSTGRES_PASSWORD=test -p 127.0.0.1::5432 $(TEST_POSTGRES_IMAGE)); \
		trap 'docker stop $$id >/dev/null' EXIT; \
		trap 'exit 1' INT TERM; \
		timeout 60 sh -c "until docker exec $$id pg_isready -h 127.0.0.1 -q; do sleep 1; done"; \
		export TEST_DATABASE_URI="postgres://postgres:test@$$(docker port $$id 5432/tcp)/postgres?sslmode=disable"; \
	fi; \
	go test -count=1 ./...

generate:
	protoc --go_out=. --go_opt=paths=source_relative \
		--go-grpc_out=. --go-grpc_opt=paths=source_relative \
		usermgmt/usermgmt.proto

clean:
	rm -f minimal-fxa-server fxa-user

