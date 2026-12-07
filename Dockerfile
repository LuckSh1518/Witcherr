# ---- build ----
FROM maven:3.10.0-eclipse-temurin-27 AS build
WORKDIR /src
COPY backend/pom.xml backend/pom.xml
RUN mvn -B -q -f backend/pom.xml dependency:go-offline
COPY backend backend
RUN mvn -B -q -f backend/pom.xml package -DskipTests

# ---- run (non-root, JRE only) ----
FROM eclipse-temurin:21-jre
RUN useradd --system --uid 10001 witcher && mkdir -p /app/data && chown -R witcher /app
WORKDIR /app
COPY --from=build /src/backend/target/witcher-backend-*.jar /app/witcher.jar
USER witcher
ENV JAVA_TOOL_OPTIONS="-XX:MaxRAMPercentage=75 -XX:+UseSerialGC"
EXPOSE 8080
ENTRYPOINT ["java", "-jar", "/app/witcher.jar"]
