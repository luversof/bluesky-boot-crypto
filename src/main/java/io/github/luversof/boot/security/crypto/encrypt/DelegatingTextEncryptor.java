package io.github.luversof.boot.security.crypto.encrypt;

import java.io.UncheckedIOException;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Supplier;
import java.util.regex.Pattern;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.crypto.encrypt.TextEncryptor;

/**
 * 암복호화 처리를 복수로 사용할 수 있도록 제공하기 위해 사용 암호화된 text의 경우 prefix로 {암호화키}값 의 형태로 복호화 대상 textEncryptor를 추즉할 수
 * 있지만 복호화의 경우 별도의 지정이 없다면 여러 encryptor중 기본 사용 encryptor가 지정되어 있어야 한고 해당 encryptor로 암호화를 처리한다.
 * Spring
 *
 * <p>지연 로더를 주면 encryptor 일부를 처음 필요할 때 읽는다. 암호화할 때, 또는 아직 모르는 id 의 {@code {id}값} 을 만났을 때 한 번 읽는다.
 * 읽기에 실패하면 그 호출만 실패하고 다음 호출에서 다시 읽는다. 단 {@link #isEncrypted} 는 암호문 모양이 아닌 값이면 읽기 실패를 무시한다.
 *
 * @author bluesky
 */
public class DelegatingTextEncryptor implements TextEncryptor {

  private static final Logger log = LoggerFactory.getLogger(DelegatingTextEncryptor.class);

  private static final String DEFAULT_ID_PREFIX = "{";

  private static final String DEFAULT_ID_SUFFIX = "}";

  /** 지연 로더를 부르게 하는 id 형식. {@code {0}} 같은 메시지 자리표시자나 JSON 값 때문에 읽지 않도록 영문자로 시작하는 이름만 받는다. */
  public static final Pattern LAZY_LOAD_ID_PATTERN = Pattern.compile("[A-Za-z][A-Za-z0-9_-]*");

  /** Spring Cloud Config 가 푸는 {@code {cipher}} 는 이 라이브러리 대상이 아니므로 지연 로더를 부르지 않는다. */
  public static final String SPRING_CLOUD_CIPHER_ID = "cipher";

  /** 내장 text·delux 가 만드는 암호문 모양. 가장 짧은 것도 IV 16바이트에 16바이트가 붙어 16진수 64자다. */
  private static final Pattern HEX_CIPHER_TEXT = Pattern.compile("[0-9a-fA-F]{64,}");

  /** 지연 로더가 돌려주는 encryptor 와, 설정에서 정한 기본 id(없으면 null). */
  public record LoadedEncryptors(
      String defaultTextEncryptorId, Map<String, TextEncryptor> textEncryptorMap) {}

  private final String idPrefix;

  private final String idSuffix;

  private volatile String defaultTextEncryptorId;

  private final Map<String, TextEncryptor> textEncryptorMap;

  // 지연 로더가 코드에서 직접 추가한 encryptor 를 덮어쓰지 않게 기억한다
  private final Set<String> addedIds = ConcurrentHashMap.newKeySet();

  private final Supplier<LoadedEncryptors> lazyLoader;

  private volatile boolean loaded;

  public DelegatingTextEncryptor(
      String defaultTextEncryptorId, Map<String, TextEncryptor> textEncryptorMap) {
    this(defaultTextEncryptorId, textEncryptorMap, DEFAULT_ID_PREFIX, DEFAULT_ID_SUFFIX);
  }

  public DelegatingTextEncryptor(
      String defaultTextEncryptorId,
      Map<String, TextEncryptor> textEncryptorMap,
      String idPrefix,
      String idSuffix) {
    this(requireDefaultId(defaultTextEncryptorId), textEncryptorMap, idPrefix, idSuffix, null);
  }

  /**
   * 지연 로더를 쓰는 생성자. 기본 id 는 null 일 수 있고, 그러면 지연 로더가 정한 기본 id 를 쓴다.
   *
   * @param defaultTextEncryptorId 처음부터 알고 있는 기본 id, 없으면 null
   * @param textEncryptorMap 처음부터 쓰는 encryptor
   * @param lazyLoader 나머지 encryptor 를 처음 필요할 때 읽는다
   */
  public DelegatingTextEncryptor(
      String defaultTextEncryptorId,
      Map<String, TextEncryptor> textEncryptorMap,
      Supplier<LoadedEncryptors> lazyLoader) {
    this(
        defaultTextEncryptorId,
        textEncryptorMap,
        DEFAULT_ID_PREFIX,
        DEFAULT_ID_SUFFIX,
        requireLazyLoader(lazyLoader));
  }

  private DelegatingTextEncryptor(
      String defaultTextEncryptorId,
      Map<String, TextEncryptor> textEncryptorMap,
      String idPrefix,
      String idSuffix,
      Supplier<LoadedEncryptors> lazyLoader) {

    if (idPrefix == null) {
      throw new IllegalArgumentException("prefix cannot be null");
    }

    if (idSuffix == null || idSuffix.isEmpty()) {
      throw new IllegalArgumentException("suffix cannot be empty");
    }

    if (idPrefix.contains(idSuffix)) {
      throw new IllegalArgumentException(
          "idPrefix " + idPrefix + " cannot contain idSuffix " + idSuffix);
    }

    if (defaultTextEncryptorId != null && !textEncryptorMap.containsKey(defaultTextEncryptorId)) {
      throw new IllegalArgumentException(
          "defaultTextEncryptorId "
              + defaultTextEncryptorId
              + " is not found in "
              + textEncryptorMap.keySet());
    }

    this.idPrefix = idPrefix;
    this.idSuffix = idSuffix;
    textEncryptorMap.keySet().forEach(this::checkId);

    this.defaultTextEncryptorId = defaultTextEncryptorId;
    // main 에서 addTextEncryptor 로 늘릴 수 있고 요청 스레드가 동시에 읽는다
    this.textEncryptorMap = new ConcurrentHashMap<>(textEncryptorMap);
    this.lazyLoader = lazyLoader;
    this.loaded = lazyLoader == null;
  }

  private static String requireDefaultId(String defaultTextEncryptorId) {
    if (defaultTextEncryptorId == null) {
      throw new IllegalArgumentException("defaultId cannot be null");
    }
    return defaultTextEncryptorId;
  }

  private static Supplier<LoadedEncryptors> requireLazyLoader(
      Supplier<LoadedEncryptors> lazyLoader) {
    if (lazyLoader == null) {
      throw new IllegalArgumentException("lazyLoader cannot be null");
    }
    return lazyLoader;
  }

  private void checkId(String id) {
    if (id == null) {
      throw new IllegalArgumentException("id cannot be null");
    }
    if (!idPrefix.isEmpty() && id.contains(idPrefix)) {
      throw new IllegalArgumentException("id " + id + " cannot contain " + idPrefix);
    }
    if (id.contains(idSuffix)) {
      throw new IllegalArgumentException("id " + id + " cannot contain " + idSuffix);
    }
  }

  private void ensureLoaded() {
    if (loaded) {
      return;
    }
    synchronized (this) {
      if (loaded) {
        return;
      }
      // 실패하면 loaded 가 false 로 남아 다음 호출에서 다시 읽는다
      var result = lazyLoader.get();
      result.textEncryptorMap().keySet().forEach(this::checkId);
      result
          .textEncryptorMap()
          .forEach((id, textEncryptor) -> {
            if (!addedIds.contains(id)) {
              textEncryptorMap.put(id, textEncryptor);
            }
          });
      if (result.defaultTextEncryptorId() != null) {
        if (!textEncryptorMap.containsKey(result.defaultTextEncryptorId())) {
          throw new IllegalStateException(
              "defaultTextEncryptorId "
                  + result.defaultTextEncryptorId()
                  + " is not found in "
                  + textEncryptorMap.keySet());
        }
        defaultTextEncryptorId = result.defaultTextEncryptorId();
      }
      loaded = true;
    }
  }

  @Override
  public String encrypt(String text) {
    ensureLoaded();
    var textEncryptorId = defaultTextEncryptorId;
    if (textEncryptorId == null) {
      throw new IllegalStateException(
          "No default textEncryptorId in "
              + textEncryptorMap.keySet()
              + " (configure bluesky-boot.crypto.config)");
    }
    return encrypt(textEncryptorId, text);
  }

  public String encrypt(String textEncryptorId, String text) {
    return this.idPrefix
        + textEncryptorId
        + this.idSuffix
        + getEncryptor(textEncryptorId).encrypt(text);
  }

  /** encryptedText는 textEncryptorId와 조합된 형태인 경우 해당 textEncryptor를 찾아 decrypt 처리 */
  @Override
  public String decrypt(String encryptedText) {

    String textEncryptorId = extractTextEncryptorId(encryptedText);
    if (textEncryptorId == null) {
      return encryptedText;
    }

    return this.textEncryptorMap.get(textEncryptorId).decrypt(extractEncryptedText(encryptedText));
  }

  /**
   * 지연 로더가 설정을 읽지 못하면({@link UncheckedIOException}) 암호문이 아닌 것으로 본다. {@code {baseUrl}} 처럼 이 라이브러리 값이
   * 아닐 수도 있는 값 하나로 앱 기동이 깨지지 않게 하기 위해서다. 값이 내장 encryptor 의 암호문 모양이면 암호문이 비밀 값으로 쓰이지 않게 그대로 실패하고, 설정
   * 내용이 잘못된 경우도 그대로 실패한다.
   */
  public boolean isEncrypted(String encryptedText) {
    try {
      return extractTextEncryptorId(encryptedText) != null;
    } catch (UncheckedIOException e) {
      if (HEX_CIPHER_TEXT.matcher(extractEncryptedText(encryptedText)).matches()) {
        throw e;
      }
      log.warn("{}: values that look encrypted stay as they are", e.getMessage());
      return false;
    }
  }

  private String extractTextEncryptorId(String encryptedText) {
    if (encryptedText == null) {
      return null;
    }
    int start = encryptedText.indexOf(this.idPrefix);
    if (start != 0) {
      return null;
    }

    int end = encryptedText.indexOf(this.idSuffix, this.idPrefix.length());
    if (end < 0) {
      return null;
    }

    var textEncryptorId = encryptedText.substring(start + this.idPrefix.length(), end);
    if (!this.textEncryptorMap.containsKey(textEncryptorId)
        && !loaded
        && !SPRING_CLOUD_CIPHER_ID.equals(textEncryptorId)
        && LAZY_LOAD_ID_PATTERN.matcher(textEncryptorId).matches()) {
      ensureLoaded();
    }
    if (!this.textEncryptorMap.containsKey(textEncryptorId)) {
      log.debug("The textEncryptorId does not exist in the textEncryptorMap : {}", textEncryptorId);
      return null;
    }
    return textEncryptorId;
  }

  /** {@link #extractTextEncryptorId} 가 접두사와 접미사를 찾은 값에만 부른다. */
  private String extractEncryptedText(String encryptedText) {
    return encryptedText.substring(
        encryptedText.indexOf(this.idSuffix, this.idPrefix.length()) + this.idSuffix.length());
  }

  /**
   * Encryptor를 직접 사용하는 경우
   *
   * @param textEncryptorId
   * @return
   */
  public TextEncryptor getEncryptor(String textEncryptorId) {
    if (!textEncryptorMap.containsKey(textEncryptorId)) {
      ensureLoaded();
    }
    if (!textEncryptorMap.containsKey(textEncryptorId)) {
      throw new IllegalArgumentException(
          "textEncryptorId " + textEncryptorId + " is not found in " + textEncryptorMap.keySet());
    }

    return this.textEncryptorMap.get(textEncryptorId);
  }

  public Set<String> textEncryptorMapKeySet() {
    ensureLoaded();
    return this.textEncryptorMap.keySet();
  }

  public DelegatingTextEncryptor addTextEncryptor(
      String textEncryptorId, TextEncryptor textEncryptor) {
    checkId(textEncryptorId);
    this.addedIds.add(textEncryptorId);
    this.textEncryptorMap.put(textEncryptorId, textEncryptor);
    return this;
  }

  public DelegatingTextEncryptor addTextEncryptor(Map<String, TextEncryptor> textEncryptorMap) {
    textEncryptorMap.keySet().forEach(this::checkId);
    this.addedIds.addAll(textEncryptorMap.keySet());
    this.textEncryptorMap.putAll(textEncryptorMap);
    return this;
  }
}
