FROM docker.elastic.co/logstash/logstash:8.11.0

# Copy configuration
COPY logstash.conf /usr/share/logstash/pipeline/

# Create log directory
RUN mkdir -p /var/log/vault /var/log/signing-service

EXPOSE 5044 9600
