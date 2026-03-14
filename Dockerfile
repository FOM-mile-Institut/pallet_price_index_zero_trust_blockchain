# Pallet Price Index Zero-Trust Blockchain
# Python 3.11 slim image for a small footprint
FROM python:3.11-slim

# Set working directory for application source
WORKDIR /app

# Install OS-level dependencies (needed for cryptographic libs)
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        gcc \
        libgmp-dev \
    && rm -rf /var/lib/apt/lists/*

# Copy and install Python dependencies first (better layer caching)
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy application source code
COPY pallet_price_index_zero_trust_blockchain.py .
COPY pallet_price_index_zero_trust_blockchain_plot.py .

# Copy the input dataset (will also be placed in /data on first run)
COPY anonymized_data_specific.json .

# Copy the entrypoint helper
COPY docker/entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

# /data is the persistent data volume:
#   - anonymized_data_specific.json  (input – seeded on first run)
#   - blockchain_<timestamp>.json    (blockchain state files)
#   - blockchain.log                 (application log)
#   - audit_log.txt                  (audit trail)
#   - *.png                          (generated price-index charts)
VOLUME ["/data"]

ENTRYPOINT ["/entrypoint.sh"]
