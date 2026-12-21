package io.github.luversof.boot.security.crypto.env;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.charset.StandardCharsets;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.context.properties.source.ConfigurationPropertySources;
import org.springframework.core.env.MapPropertySource;
import org.springframework.core.env.StandardEnvironment;
import org.springframework.core.env.SystemEnvironmentPropertySource;
import org.springframework.core.io.ByteArrayResource;
import org.springframework.core.io.support.EncodedResource;
import org.springframework.security.crypto.encrypt.Encryptors;

import io.github.luversof.boot.security.crypto.factory.TextEncryptorFactories;
import io.github.luversof.boot.security.crypto.support.DecryptPropertySourceFactory;

class DecryptEnvironmentPostProcessorTests {

  @Test
  void decryptsEncryptedPropertiesAndLeavesOthers() {
    var encrypted = TextEncryptorFactories.getDelegatingTextEncryptor().encrypt("db-password");
    var environment = new StandardEnvironment();
    environment
        .getPropertySources()
        .addFirst(
            new MapPropertySource(
                "test",
                Map.of(
                    "app.password",
                    encrypted,
                    "app.plain",
                    "as-is",
                    "app.list[0]",
                    encrypted,
                    "app.list[1]",
                    "second")));

    new DecryptEnvironmentPostProcessor()
        .postProcessEnvironment(environment, new SpringApplication());

    assertThat(environment.getProperty("app.password")).isEqualTo("db-password");
    assertThat(environment.getProperty("app.plain")).isEqualTo("as-is");
    assertThat(environment.getProperty("app.list[0]")).isEqualTo("db-password");
    assertThat(environment.getProperty("app.list[1]")).isEqualTo("second");
  }

  @Test
  void higherPlainListValueOverridesLowerEncryptedOne() {
    var encrypted = TextEncryptorFactories.getDelegatingTextEncryptor().encrypt("db-password");
    var environment = new StandardEnvironment();
    environment
        .getPropertySources()
        .addLast(new MapPropertySource("lower", Map.of("app.list[0]", encrypted)));
    environment
        .getPropertySources()
        .addFirst(new MapPropertySource("higher", Map.of("app.list[0]", "plain")));

    new DecryptEnvironmentPostProcessor()
        .postProcessEnvironment(environment, new SpringApplication());

    assertThat(environment.getProperty("app.list[0]")).isEqualTo("plain");
  }

  @Test
  void environmentVariableOverridesLowerEncryptedOne() {
    // 예전에는 키 표기가 달라 덮어쓴 것을 못 알아보고 아래 파일의 값이 이겼다
    var encryptor = TextEncryptorFactories.getDelegatingTextEncryptor();
    var environment = new StandardEnvironment();
    environment
        .getPropertySources()
        .addLast(
            new MapPropertySource(
                "lower",
                Map.of(
                    "app.secret", encryptor.encrypt("low"),
                    "app.other-secret", encryptor.encrypt("low"),
                    "app.list[0]", encryptor.encrypt("first"),
                    "app.list[1]", "user:${app.secret}")));
    environment
        .getPropertySources()
        .addFirst(
            new SystemEnvironmentPropertySource(
                "test-systemEnvironment",
                Map.of("APP_SECRET", "plain", "APP_OTHERSECRET", encryptor.encrypt("high"))));
    ConfigurationPropertySources.attach(environment);

    new DecryptEnvironmentPostProcessor().postProcessEnvironment(environment, null);

    assertThat(environment.getProperty("app.secret")).isEqualTo("plain");
    assertThat(environment.getProperty("app.other-secret")).isEqualTo("high");
    assertThat(environment.getProperty("app.list[0]")).isEqualTo("first");
    assertThat(environment.getProperty("app.list[1]")).isEqualTo("user:plain");
  }

  @Test
  void usesEncryptorsAddedToTheSharedInstance() {
    // 예전에는 이 후처리기가 자기 인스턴스를 따로 만들어 main 에서 추가한 encryptor 를 못 봤다
    TextEncryptorFactories.getDelegatingTextEncryptor()
        .addTextEncryptor("eppTestNoOp", Encryptors.noOpText());
    var environment = new StandardEnvironment();
    environment
        .getPropertySources()
        .addFirst(new MapPropertySource("test", Map.of("app.value", "{eppTestNoOp}plain")));

    new DecryptEnvironmentPostProcessor()
        .postProcessEnvironment(environment, new SpringApplication());

    assertThat(environment.getProperty("app.value")).isEqualTo("plain");
  }

  @Test
  void brokenCipherTextFailsWithTheKeyName() {
    var environment = new StandardEnvironment();
    environment
        .getPropertySources()
        .addFirst(new MapPropertySource("test", Map.of("app.broken", "{text}zz")));

    var processor = new DecryptEnvironmentPostProcessor();
    var application = new SpringApplication();

    assertThatThrownBy(() -> processor.postProcessEnvironment(environment, application))
        .isInstanceOf(IllegalStateException.class)
        .hasMessageContaining("app.broken");
  }

  @Test
  void propertySourceFactoryDecrypts() throws Exception {
    var encrypted = TextEncryptorFactories.getDelegatingTextEncryptor().encrypt("mongo-password");
    var resource =
        new EncodedResource(
            new ByteArrayResource(
                ("k1=" + encrypted + "\nk2=plain").getBytes(StandardCharsets.UTF_8)));

    var source = new DecryptPropertySourceFactory().createPropertySource("test", resource);

    assertThat(source.getProperty("k1")).isEqualTo("mongo-password");
    assertThat(source.getProperty("k2")).isEqualTo("plain");
  }

  @Test
  void propertySourceFactoryFailsWithTheKeyName() {
    var resource =
        new EncodedResource(new ByteArrayResource("k1={text}zz".getBytes(StandardCharsets.UTF_8)));
    var factory = new DecryptPropertySourceFactory();

    assertThatThrownBy(() -> factory.createPropertySource("test", resource))
        .isInstanceOf(IllegalStateException.class)
        .hasMessageContaining("k1");
  }
}
