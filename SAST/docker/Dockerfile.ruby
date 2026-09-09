# Brakeman. No upstream multi-arch image exists, and the gem is tiny.
FROM ruby:3.3-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && gem install brakeman --no-document

WORKDIR /src
