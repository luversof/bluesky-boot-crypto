package io.github.luversof.boot.security.crypto.env;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.charset.StandardCharsets;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.context.properties.bind.Bindable;
import org.springframework.boot.context.properties.bind.Binder;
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
  void higherPlainValueInAnotherSpellingOverridesLowerEncryptedOne() {
    // 예전에는 camelCase 키를 글자 그대로만 찾아 덮어쓴 값 대신 아래 암호문의 값이 이겼다
    var encryptor = TextEncryptorFactories.getDelegatingTextEncryptor();
    var environment = new StandardEnvironment();
    var sources = environment.getPropertySources();
    sources.addLast(
        new MapPropertySource(
            "lower",
            Map.of(
                "app.clientSecret", encryptor.encrypt("low"),
                "app.api-key", encryptor.encrypt("low"))));
    sources.addFirst(
        new MapPropertySource(
            "higher", Map.of("app.client-secret", "plain", "app.apiKey", "plain")));
    ConfigurationPropertySources.attach(environment);

    new DecryptEnvironmentPostProcessor().postProcessEnvironment(environment, null);

    var binder = Binder.get(environment);
    assertThat(binder.bind("app.client-secret", String.class).get()).isEqualTo("plain");
    assertThat(binder.bind("app.api-key", String.class).get()).isEqualTo("plain");
    assertThat(environment.getProperty("app.client-secret")).isEqualTo("plain");
  }

  @Test
  void decryptsEveryKeyShapeOfEnvironmentVariables() {
    // 예전에는 APP_SECRET 모양만 풀리고 대시가 있는 키와 목록은 암호문 그대로였다
    var encryptor = TextEncryptorFactories.getDelegatingTextEncryptor();
    var environment = new StandardEnvironment();
    var sources = environment.getPropertySources();
    sources.replace(
        StandardEnvironment.SYSTEM_ENVIRONMENT_PROPERTY_SOURCE_NAME,
        new SystemEnvironmentPropertySource(
            StandardEnvironment.SYSTEM_ENVIRONMENT_PROPERTY_SOURCE_NAME,
            Map.of(
                "APP_SECRET", encryptor.encrypt("secret"),
                "APP_OTHERSECRET", encryptor.encrypt("other"),
                "APP_LIST_0_", encryptor.encrypt("first"),
                "APP_LIST_1_", "second",
                "APP_USERS_0_PASSWORD", encryptor.encrypt("user"),
                "APP_USERS_0_NAME", "board",
                "APP_OVERRIDDENSECRET", encryptor.encrypt("low"))));
    sources.addFirst(new MapPropertySource("higher", Map.of("app.overridden-secret", "plain")));
    ConfigurationPropertySources.attach(environment);

    new DecryptEnvironmentPostProcessor().postProcessEnvironment(environment, null);

    var binder = Binder.get(environment);
    assertThat(environment.getProperty("app.secret")).isEqualTo("secret");
    assertThat(environment.getProperty("app.other-secret")).isEqualTo("other");
    assertThat(binder.bind("app.other-secret", String.class).get()).isEqualTo("other");
    assertThat(binder.bind("app.list", Bindable.listOf(String.class)).get())
        .containsExactly("first", "second");
    assertThat(binder.bind("app.users[0].password", String.class).get()).isEqualTo("user");
    assertThat(binder.bind("app.users[0].name", String.class).get()).isEqualTo("board");
    assertThat(binder.bind("app.overridden-secret", String.class).get()).isEqualTo("plain");
  }

  @Test
  void underscoreInAMapKeyIsNotSplit() {
    // 풀어 둔 값을 전부 환경변수처럼 다루면 my_client 가 my.client 로도 읽혀 없는 항목이 생긴다
    var encrypted = TextEncryptorFactories.getDelegatingTextEncryptor().encrypt("secret");
    var environment = new StandardEnvironment();
    environment
        .getPropertySources()
        .addFirst(
            new MapPropertySource(
                "test", Map.of("app.clients.my_client.client-secret", encrypted)));
    ConfigurationPropertySources.attach(environment);

    new DecryptEnvironmentPostProcessor().postProcessEnvironment(environment, null);

    var clients =
        Binder.get(environment)
            .bind("app.clients", Bindable.mapOf(String.class, ClientSecret.class))
            .get();
    assertThat(clients).containsOnlyKeys("my_client");
    assertThat(clients.get("my_client").clientSecret()).isEqualTo("secret");
  }

  record ClientSecret(String clientSecret) {}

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
