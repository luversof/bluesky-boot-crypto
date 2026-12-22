package io.github.luversof.boot.security.crypto.encrypt;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.util.HashMap;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.springframework.security.crypto.encrypt.Encryptors;
import org.springframework.security.crypto.encrypt.TextEncryptor;

class DelegatingTextEncryptorTests {

  private final DelegatingTextEncryptor encryptor =
      new DelegatingTextEncryptor(
          "a",
          Map.of("a", Encryptors.text("pw", "0123456789abcdef"), "noop", Encryptors.noOpText()));

  @Test
  void roundTripWithIdPrefix() {
    var encrypted = encryptor.encrypt("hello");

    assertThat(encrypted).startsWith("{a}");
    assertThat(encryptor.isEncrypted(encrypted)).isTrue();
    assertThat(encryptor.decrypt(encrypted)).isEqualTo("hello");
  }

  @Test
  void plainOrUnknownIdIsReturnedAsIs() {
    assertThat(encryptor.decrypt("plain")).isEqualTo("plain");
    assertThat(encryptor.decrypt("{unknown}abc")).isEqualTo("{unknown}abc");
    assertThat(encryptor.isEncrypted("{unknown}abc")).isFalse();
    assertThat(encryptor.decrypt(null)).isNull();
  }

  @Test
  void multiCharacterSuffixIsCutCompletely() {
    // 예전에는 접미사를 1글자로 가정해 "]" 하나가 값 앞에 남았다
    var bracketed =
        new DelegatingTextEncryptor("noop", Map.of("noop", Encryptors.noOpText()), "[[", "]]");

    assertThat(bracketed.decrypt("[[noop]]value")).isEqualTo("value");
    assertThat(bracketed.encrypt("value")).isEqualTo("[[noop]]value");
  }

  @Test
  void suffixStartingWithPrefixIsSearchedAfterThePrefix() {
    // 예전에는 접미사를 0번부터 찾아 접두사 자리에서 잡혔다
    var overlapping =
        new DelegatingTextEncryptor("b", Map.of("b", Encryptors.noOpText()), "a", "ab");

    assertThat(overlapping.isEncrypted("abc")).isFalse();
    assertThat(overlapping.decrypt("ababvalue")).isEqualTo("value");
  }

  @Test
  void rejectsNullId() {
    var map = new HashMap<String, TextEncryptor>();
    map.put("a", Encryptors.noOpText());
    map.put(null, Encryptors.noOpText());

    assertThatThrownBy(() -> new DelegatingTextEncryptor("a", map))
        .isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  void addedEncryptorIsUsedForDecrypt() {
    var mutable = new DelegatingTextEncryptor("noop", Map.of("noop", Encryptors.noOpText()));
    mutable.addTextEncryptor("other", Encryptors.noOpText());

    assertThat(mutable.decrypt("{other}x")).isEqualTo("x");
  }

  @Test
  void addRejectsIdContainingSuffix() {
    // 예전에는 검사 없이 들어가 "{a}b}..." 를 복호화하지 못하고 암호문을 그대로 돌려줬다
    var mutable = new DelegatingTextEncryptor("noop", Map.of("noop", Encryptors.noOpText()));
    var noOp = Encryptors.noOpText();
    var others = Map.of("c}d", noOp);

    assertThatThrownBy(() -> mutable.addTextEncryptor("a}b", noOp))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> mutable.addTextEncryptor(others))
        .isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  void lazyLoaderIsNotCalledForValuesThatAreNotOurs() {
    var calls = new int[1];
    var lazy =
        new DelegatingTextEncryptor(
            null,
            Map.of(),
            () -> {
              calls[0]++;
              return new DelegatingTextEncryptor.LoadedEncryptors(
                  "lazy", Map.of("lazy", Encryptors.noOpText()));
            });

    // Spring Cloud 의 {cipher}, 메시지 자리표시자, JSON 값
    assertThat(lazy.isEncrypted("{cipher}abc")).isFalse();
    assertThat(lazy.isEncrypted("{0} is required")).isFalse();
    assertThat(lazy.isEncrypted("{\"a\":1}")).isFalse();
    assertThat(calls[0]).isZero();

    assertThat(lazy.decrypt("{lazy}value")).isEqualTo("value");
    assertThat(lazy.encrypt("value")).isEqualTo("{lazy}value");
    assertThat(calls[0]).isOne();
  }

  @Test
  void unreadableSettingsAreNotEncryptedButDecryptStillFails() {
    var lazy =
        new DelegatingTextEncryptor(
            null,
            Map.of(),
            () -> {
              throw new UncheckedIOException("Cannot read", new IOException("down"));
            });

    // {baseUrl} 같은 남의 값 하나로 기동이 깨지면 안 된다
    assertThat(lazy.isEncrypted("{baseUrl}/login/oauth2/code/{registrationId}")).isFalse();
    assertThat(lazy.isEncrypted("{noop}password")).isFalse();
    assertThatThrownBy(() -> lazy.decrypt("{text}abc")).isInstanceOf(UncheckedIOException.class);
  }

  @Test
  void unreadableSettingsDoNotLetRealCipherTextThrough() {
    // 예전에는 암호문이 그대로 비밀 값으로 쓰인 채 앱이 떴다
    var lazy =
        new DelegatingTextEncryptor(
            null,
            Map.of(),
            () -> {
              throw new UncheckedIOException("Cannot read", new IOException("down"));
            });
    var text = "{text}" + Encryptors.text("pw", "0123456789abcdef").encrypt("");
    var delux = "{text2}" + Encryptors.delux("pw", "0123456789abcdef").encrypt("");

    assertThatThrownBy(() -> lazy.isEncrypted(text)).isInstanceOf(UncheckedIOException.class);
    assertThatThrownBy(() -> lazy.isEncrypted(delux)).isInstanceOf(UncheckedIOException.class);
  }

  @Test
  void invalidSettingsStillFailIsEncrypted() {
    var lazy =
        new DelegatingTextEncryptor(
            null,
            Map.of(),
            () -> {
              throw new IllegalStateException("bluesky-boot.crypto.text.password is required");
            });

    assertThatThrownBy(() -> lazy.isEncrypted("{text}abc"))
        .isInstanceOf(IllegalStateException.class);
  }

  @Test
  void lazyLoaderDoesNotReplaceAddedEncryptors() {
    var lazy =
        new DelegatingTextEncryptor(
            null,
            Map.of(),
            () ->
                new DelegatingTextEncryptor.LoadedEncryptors(
                    null, Map.of("a", Encryptors.text("pw", "0123456789abcdef"))));
    lazy.addTextEncryptor("a", Encryptors.noOpText());

    assertThat(lazy.encrypt("a", "x")).isEqualTo("{a}x");
  }

  @Test
  void encryptWithUnknownIdFailsWithTheId() {
    assertThatThrownBy(() -> encryptor.encrypt("nope", "x"))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("nope");
  }
}
