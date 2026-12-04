# SPDX-License-Identifier: Apache-2.0
# Copyright 2025 Tomasz Zysko (CrazyRat) <https://crazyrat.ninja>
# The shared aggregator image.
#
# aggregate.py is baked in at build time rather than bind-mounted, so the
# results directory stays the only host path this container ever sees — and so
# the image is a fixed, rebuildable artefact rather than something that changes
# under a running scan.
#
# This file and aggregate.py beside it are identical in sastkit and dastkit;
# only the tag differs, and it is supplied on the build command line. The
# install path is deliberately kit-neutral for the same reason.
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

COPY aggregate.py /opt/kit/aggregate.py

WORKDIR /out
ENTRYPOINT ["python3", "/opt/kit/aggregate.py"]
