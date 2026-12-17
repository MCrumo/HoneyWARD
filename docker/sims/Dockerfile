# mh-sims: the site's Python side in one image, used by several services of the generated
# docker-compose.yml: the clinical-device simulators (one service per serial port), the
# simulated legitimate consumers, and one-shot jobs (synthetic DICOM studies, loading them
# into Orthanc, loading the integration engine's channels).
FROM python:3.12-slim
RUN pip install --no-cache-dir pydicom==3.0.2 numpy==2.5.5
COPY simulators/ /opt/mh/simulators/
COPY framework/ /opt/mh/
WORKDIR /opt/mh
