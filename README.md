# Goofy Protocol Core Java
The Java Core for the Goofy Protocol, handling encryption and Identity Handles.

Extracted from my original [repo](https://github.com/marceldobehere/goofy-protocol-fis).

## Add as dependency
To add the core lib as a dependency, you need to firstly add the Github Repository to your pom.xml:
```xml
<repositories>
    <repository>
        <id>github</id>
        <name>goofy-protocol</name>
        <url>https://maven.pkg.github.com/goofy-protocol/goofy-protocol-core-java</url>
    </repository>
</repositories>
```
Then you can add the dependency:
```xml
<dependency>
    <groupId>com.masl</groupId>
    <artifactId>goofy-protocol-core</artifactId>
    <version>[0.0.1,)</version>
</dependency>
```

## Build
Build it using `mvn clean install`.

This will also run the unit tests.

## Performance testing
You can run the tests inside `CryptoPerfTests.java` to check the performance on your machine. 
These are disabled by default, as they take ~15 minutes.

You will find the performance tests result inside the `build/reports` directory.