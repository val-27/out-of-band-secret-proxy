.PHONY: build test tidy genca up down logs demo clean

build:
	go build -o bin/oob-proxy ./cmd/proxy
	go build -o bin/genca ./cmd/genca

test:
	go test ./...

tidy:
	go mod tidy

genca: build
	mkdir -p certs
	./bin/genca -cert certs/ca.crt -key certs/ca.key

up:
	docker compose up --build -d

down:
	docker compose down -v

logs:
	docker compose logs -f egress-proxy

demo:
	bash ./scripts/demo.sh

clean:
	rm -rf bin/ certs/
	docker compose down -v --remove-orphans 2>/dev/null || true
