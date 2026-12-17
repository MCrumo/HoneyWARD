# mh-grafana: the site's dashboard (Grafana OSS 13.0.2, pinned by digest, arm64 and amd64)
# with the SQLite data source plugin baked in (downloaded by build-grafana-image.sh), so
# nothing is downloaded at run time.
FROM grafana/grafana-oss:13.0.2@sha256:5dad0df181cb644a14e13617b913b261a54f7d4fd4510721dba420929f35bea2
ENV GF_PATHS_PLUGINS=/opt/grafana-plugins
COPY plugins/ /opt/grafana-plugins/
