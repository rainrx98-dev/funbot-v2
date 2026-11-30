.PHONY: verify build windows clean

verify:
	go mod verify
	go vet ./...

build: verify
	go build -trimpath -ldflags="-s -w" -o funbot .

windows: verify
	GOOS=windows GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o funbot.exe .

clean:
	rm -f funbot funbot.exe
