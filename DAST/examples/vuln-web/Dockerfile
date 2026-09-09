# The deliberately weak target `dastkit selftest` scans.
#
# It exists to answer one question that no other check can: does each web tool
# still find what it is supposed to find? A scanner that exits 0, writes valid
# JSON and reports nothing at all looks healthy from the outside, and that is
# the failure mode which quietly erodes coverage. So this image serves, on
# purpose, one instance of each thing the web scope is meant to catch.
#
# It listens only on the private docker network the selftest creates, is torn
# down when the selftest finishes, and every credential in it is fake.
FROM nginx:alpine

COPY site /usr/share/nginx/html
COPY default.conf /etc/nginx/conf.d/default.conf

HEALTHCHECK --interval=2s --timeout=2s --retries=15 \
  CMD wget -q -O /dev/null http://127.0.0.1/ || exit 1
