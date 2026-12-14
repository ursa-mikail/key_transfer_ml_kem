FROM golang:1.24-alpine AS build
WORKDIR /src
COPY . .
RUN go mod tidy && CGO_ENABLED=0 go build -o /api .

FROM alpine:3.20
RUN mkdir -p /data
COPY --from=build /api /api
EXPOSE 8081
CMD ["/api"]
