FROM golang:1.27.4-alpine AS bau
ARG VERSION=entwicklung
WORKDIR /quelle
COPY go.mod ./
COPY *.go ./
RUN go vet . && go test . && CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /storr . \
 && mkdir /daten

FROM scratch
COPY --from=bau /storr /storr
COPY --from=bau --chown=10001:10001 /daten /daten
USER 10001:10001
ENV STORR_DATEN=/daten STORR_ADRESSE=:9000
VOLUME /daten
EXPOSE 9000
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s CMD ["/storr", "-gesund"]
ENTRYPOINT ["/storr"]
