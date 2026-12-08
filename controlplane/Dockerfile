FROM golang:1.25-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY *.go schema.sql console.html account.html account_email.html desktop_downloads.js sqlite_export.py routing-presets.json ./
COPY install ./install
COPY locales ./locales
COPY account_assets ./account_assets
RUN CGO_ENABLED=0 go build -trimpath -o /out/cc-controlplane .

FROM alpine:3.22
RUN apk add --no-cache ca-certificates
COPY --from=build /out/cc-controlplane /usr/local/bin/cc-controlplane
USER 65532:65532
EXPOSE 8443
ENTRYPOINT ["cc-controlplane"]
CMD ["serve", "--listen", "0.0.0.0"]
