package io.github.luversof.boot.security.crypto.factory;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.UncheckedIOException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.SocketTimeoutException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.WebApplicationType;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.security.crypto.encrypt.Encryptors;
import org.springframework.security.crypto.encrypt.TextEncryptor;

import io.github.luversof.boot.security.crypto.encrypt.BlueskyTextEncryptor;

class TextEncryptorFactoriesTests {

  private static final String TEXT_PASSWORD = "bluesky-boot.crypto.text.password";

  private static final String TEXT_SALT = "bluesky-boot.crypto.text.salt";

  private static final String SALT = "0123456789abcdef";

  /** surefire 가 bluesky-boot.crypto.config 로 넘기는 테스트 전용 설정 */
  private static final String TEST_CONFIG = "classpath:crypto-test.properties";

  @Test
  void sharedInstanceUsesTheConfiguredKey() {
    var encryptor = TextEncryptorFactories.getDelegatingTextEncryptor();
    var encrypted = encryptor.encrypt("secret");

    assertThat(encrypted).startsWith("{text}");
    assertThat(encryptor.decrypt(encrypted)).isEqualTo("secret");
  }

  @Test
  void sharedInstanceKeepsAddedEncryptors() {
    // 예전에는 매번 새로 만들어 main 에서 addTextEncryptor 한 것이 사라졌다
    TextEncryptorFactories.getDelegatingTextEncryptor()
        .addTextEncryptor("factoriesTestNoOp", Encryptors.noOpText());

    assertThat(TextEncryptorFactories.getDelegatingTextEncryptor())
        .isSameAs(TextEncryptorFactories.getDelegatingTextEncryptor());
    assertThat(
            TextEncryptorFactories.getDelegatingTextEncryptor().decrypt("{factoriesTestNoOp}plain"))
        .isEqualTo("plain");
  }

  @Test
  void withoutConfigNothingIsEncryptedOrDecrypted() {
    var encryptor = TextEncryptorFactories.createFromBlueskyTextEncryptors(List.of(), () -> null);

    assertThat(encryptor.isEncrypted("{text}abc")).isFalse();
    assertThat(encryptor.decrypt("{text}abc")).isEqualTo("{text}abc");
    assertThatThrownBy(() -> encryptor.encrypt("x"))
        .isInstanceOf(IllegalStateException.class)
        .hasMessageContaining("bluesky-boot.crypto.config");
  }

  @Test
  @ExtendWith(OutputCaptureExtension.class)
  void missingConfigIsWarnedAfterStartup(CapturedOutput output) {
    TextEncryptorFactories.load(null);
    var before = output.getAll().length();
    var application = new SpringApplication(Object.class);
    application.setWebApplicationType(WebApplicationType.NONE);

    application.run().close();

    // 기동 중 Spring Boot 가 로그를 막는 구간이 지난 뒤에 한 번 더 남긴다
    assertThat(output.getAll().substring(before))
        .contains("bluesky-boot.crypto.config (BLUESKY_BOOT_CRYPTO_CONFIG) is not set");
  }

  @Test
  void silentSettingsServerTimesOut() throws Exception {
    try (var server = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
      var url = "http://127.0.0.1:" + server.getLocalPort() + "/crypto.properties";
      var resource = TextEncryptorFactories.resource(url, 200);

      assertThatThrownBy(resource::getInputStream).isInstanceOf(SocketTimeoutException.class);
    }
  }

  @Test
  void configIsReadOnlyWhenFirstNeeded() {
    var calls = new int[1];
    var encryptor =
        TextEncryptorFactories.createFromBlueskyTextEncryptors(
            List.of(),
            () -> {
              calls[0]++;
              return TEST_CONFIG;
            });

    assertThat(calls[0]).isZero();
    var encrypted = encryptor.encrypt("secret");
    assertThat(encryptor.decrypt(encrypted)).isEqualTo("secret");
    assertThat(calls[0]).isOne();
  }

  @Test
  void configOverridesSpringFactoriesButNotTheirDefault() {
    var custom = new NamedNoOp("custom", true);
    var sameIdAsConfig = new NamedNoOp("text", false);

    var encryptor =
        TextEncryptorFactories.createFromBlueskyTextEncryptors(
            List.of(custom, sameIdAsConfig), () -> TEST_CONFIG);

    assertThat(encryptor.encrypt("x")).isEqualTo("{custom}x");
    // text 는 설정의 키로 바뀌어 no-op 이 아니다
    assertThat(encryptor.encrypt("text", "x")).isNotEqualTo("{text}x");
  }

  @Test
  void defaultEncryptorIdFromConfigWins() {
    var loaded =
        TextEncryptorFactories.toEncryptors(
            Map.of(
                TEXT_PASSWORD,
                "pw",
                TEXT_SALT,
                SALT,
                "bluesky-boot.crypto.text2.encryptor",
                "delux",
                "bluesky-boot.crypto.text2.password",
                "pw2",
                "bluesky-boot.crypto.text2.salt",
                SALT,
                "bluesky-boot.crypto.default-encryptor-id",
                "text2"));

    assertThat(loaded.defaultTextEncryptorId()).isEqualTo("text2");
    assertThat(loaded.textEncryptorMap()).containsOnlyKeys("text", "text2");
  }

  @Test
  void otherSettingsAreIgnored() {
    // config server 의 합친 .properties 에는 다른 설정이 섞여 온다
    var loaded =
        TextEncryptorFactories.toEncryptors(
            Map.of(
                TEXT_PASSWORD,
                "pw",
                TEXT_SALT,
                SALT,
                "spring.datasource.password",
                "x",
                "bluesky-boot.connection-info.readers.a.properties.password",
                "{text}x"));

    assertThat(loaded.textEncryptorMap()).containsOnlyKeys("text");
  }

  @Test
  void readsAPropertiesFileByPlainPath(@TempDir Path dir) throws Exception {
    var file = dir.resolve("crypto.properties");
    Files.writeString(file, TEXT_PASSWORD + "=pw\n" + TEXT_SALT + "=" + SALT + "\n");

    assertThat(TextEncryptorFactories.readSettings(file.toString()))
        .containsEntry(TEXT_PASSWORD, "pw")
        .containsEntry(TEXT_SALT, SALT);
  }

  @Test
  void readsADirectoryLikeAMountedSecret(@TempDir Path dir) throws Exception {
    Files.writeString(dir.resolve(TEXT_PASSWORD), "pw\n");
    Files.writeString(dir.resolve(TEXT_SALT), SALT + "\r\n");
    Files.createDirectory(dir.resolve("..data"));
    Files.writeString(dir.resolve("..data").resolve("ignored"), "x");

    assertThat(TextEncryptorFactories.readSettings(dir.toString()))
        .containsOnly(Map.entry(TEXT_PASSWORD, "pw"), Map.entry(TEXT_SALT, SALT));
  }

  @Test
  void unreadableLocationFailsAndIsRetried() {
    var location = new String[] {"classpath:missing-crypto.properties"};
    var encryptor =
        TextEncryptorFactories.createFromBlueskyTextEncryptors(List.of(), () -> location[0]);

    assertThatThrownBy(() -> encryptor.encrypt("x"))
        .isInstanceOf(UncheckedIOException.class)
        .hasMessageContaining("missing-crypto.properties");

    location[0] = TEST_CONFIG;
    assertThat(encryptor.encrypt("x")).startsWith("{text}");
  }

  @Test
  @ExtendWith(OutputCaptureExtension.class)
  void unreadableLocationLeavesValuesAndIsWarnedAfterStartup(CapturedOutput output) {
    var encryptor =
        TextEncryptorFactories.createFromBlueskyTextEncryptors(
            List.of(), () -> "classpath:missing-crypto.properties");

    assertThat(encryptor.isEncrypted("{baseUrl}/login")).isFalse();

    var before = output.getAll().length();
    var application = new SpringApplication(Object.class);
    application.setWebApplicationType(WebApplicationType.NONE);
    application.run().close();

    assertThat(output.getAll().substring(before))
        .contains("Cannot read text encryptor settings from classpath:missing-crypto.properties");
    // 읽히면 경고 대상에서 빠진다(다른 테스트에 남지 않게)
    TextEncryptorFactories.load(TEST_CONFIG);
  }

  @Test
  void configWithoutAnyEncryptorFailsWithTheLocation(@TempDir Path dir) throws Exception {
    // config server 는 application 이름이 틀려도 200 을 주고 crypto 키만 빠진다
    var file = dir.resolve("typo.properties");
    Files.writeString(file, "spring.application.name=other\n");
    var location = file.toString();

    assertThatThrownBy(() -> TextEncryptorFactories.load(location))
        .isInstanceOf(IllegalStateException.class)
        .hasMessageContaining("typo.properties");

    // spring.factories 의 encryptor 를 기본으로 고르기만 하는 설정은 정상이다
    Files.writeString(file, "bluesky-boot.crypto.default-encryptor-id=custom\n");
    assertThat(TextEncryptorFactories.load(location).defaultTextEncryptorId()).isEqualTo("custom");
  }

  @Test
  void createsCustomEncryptorClasses() {
    var withKey =
        TextEncryptorFactories.create("a", PasswordSaltEncryptor.class.getName(), "pw", null);
    var noArgs = TextEncryptorFactories.create("b", NoArgsEncryptor.class.getName(), null, null);

    assertThat(withKey.encrypt("x")).isEqualTo("pw:null:x");
    assertThat(noArgs.encrypt("x")).isEqualTo("x");
  }

  @Test
  void rejectsBadSettings() {
    var notEncryptor = String.class.getName();
    assertThatThrownBy(() -> TextEncryptorFactories.create("a", notEncryptor, "p", "s"))
        .isInstanceOf(IllegalStateException.class)
        .hasMessageContaining("does not implement TextEncryptor");
    assertThatThrownBy(() -> TextEncryptorFactories.create("a", "no.such.Encryptor", "p", "s"))
        .isInstanceOf(IllegalStateException.class)
        .hasMessageContaining("no.such.Encryptor");
    assertThatThrownBy(() -> TextEncryptorFactories.create("a", null, null, SALT))
        .isInstanceOf(IllegalStateException.class)
        .hasMessageContaining("bluesky-boot.crypto.a.password");

    var dotted = Map.of("bluesky-boot.crypto.a.b.password", "pw");
    var cipher = Map.of("bluesky-boot.crypto.cipher.password", "pw");
    assertThatThrownBy(() -> TextEncryptorFactories.toEncryptors(dotted))
        .isInstanceOf(IllegalStateException.class)
        .hasMessageContaining("a.b");
    assertThatThrownBy(() -> TextEncryptorFactories.toEncryptors(cipher))
        .isInstanceOf(IllegalStateException.class)
        .hasMessageContaining("cipher");
  }

  public static class PasswordSaltEncryptor implements TextEncryptor {

    private final String prefix;

    public PasswordSaltEncryptor(String password, String salt) {
      this.prefix = password + ":" + salt + ":";
    }

    @Override
    public String encrypt(String text) {
      return prefix + text;
    }

    @Override
    public String decrypt(String encryptedText) {
      return encryptedText.substring(prefix.length());
    }
  }

  public static class NoArgsEncryptor implements TextEncryptor {

    @Override
    public String encrypt(String text) {
      return text;
    }

    @Override
    public String decrypt(String encryptedText) {
      return encryptedText;
    }
  }

  private record NamedNoOp(String id, boolean isDefault) implements BlueskyTextEncryptor {

    @Override
    public String getEncryptorId() {
      return id;
    }

    @Override
    public boolean isDefaultEncryptor() {
      return isDefault;
    }

    @Override
    public String encrypt(String text) {
      return text;
    }

    @Override
    public String decrypt(String encryptedText) {
      return encryptedText;
    }
  }
}
