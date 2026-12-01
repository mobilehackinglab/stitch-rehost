FROM stitch_base
RUN apt-get update && apt-get install -y --no-install-recommends cmake ninja-build pkg-config && rm -rf /var/lib/apt/lists/*
ARG TARGET
ARG REPO
ARG COMMIT
COPY harness /harness
COPY build_lf.sh /build_lf.sh
RUN bash /build_lf.sh "$TARGET" "$REPO" "$COMMIT"
