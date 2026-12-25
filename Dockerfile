FROM golang:1.23-alpine AS build
WORKDIR /src
COPY go.mod main.go ./
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o /gw .

FROM scratch
COPY --from=build /gw /gw
EXPOSE 8080
ENTRYPOINT ["/gw"]