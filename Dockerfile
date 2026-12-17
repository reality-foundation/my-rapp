# The node: the Reality jar, this project's jar, the keys and the WASM binary.
# amazoncorretto is glibc-based, which the WASM runtime's native library needs.
FROM amazoncorretto:17
RUN yum install -y -q curl && yum clean all || true
WORKDIR /app
COPY keys/ keys/
COPY wasm/ wasm/
COPY lib/reality-combined-assembly-*.jar reality.jar
COPY target/scala-3.10.1/my-rapp_3-0.1.0.jar my-rapp.jar
CMD ["java", "-cp", "reality.jar:my-rapp.jar", "MyRappApp"]
