FROM maven:3.9-eclipse-temurin-21 AS build
WORKDIR /app
COPY pom.xml .
COPY src src
RUN mvn -q package -DskipTests
FROM eclipse-temurin:21-jre
COPY --from=build /app/target/app.jar /app.jar
RUN mkdir /data && chown 10001 /data
USER 10001
ENTRYPOINT ["java","-jar","/app.jar"]
