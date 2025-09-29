FROM docker.elastic.co/elasticsearch/elasticsearch:8.11.0

# Copy custom configuration
COPY elasticsearch.yml /usr/share/elasticsearch/config/

# Set environment variables
ENV discovery.type=single-node
ENV xpack.security.enabled=false
ENV xpack.security.enrollment.enabled=false
ENV "ES_JAVA_OPTS=-Xms512m -Xmx512m"

# Create data directory
RUN mkdir -p /usr/share/elasticsearch/data && \
    chown -R elasticsearch:elasticsearch /usr/share/elasticsearch/data

EXPOSE 9200 9300
