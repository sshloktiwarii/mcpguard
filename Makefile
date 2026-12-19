.PHONY: build vet test bench clean

build:
	go build -o mcpguard ./cmd/mcpguard

vet:
	go vet ./...

test:
	go test -v -race -timeout 10s ./...

bench:
	go test -bench=BenchmarkFramingLatency -benchmem ./internal/transport

clean:
	rm -f mcpguard
