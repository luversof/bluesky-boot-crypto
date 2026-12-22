package io.github.luversof.boot.security.crypto.factory;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.URLConnection;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeSet;
import java.util.function.Supplier;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.core.io.DefaultResourceLoader;
import org.springframework.core.io.FileSystemResource;
import org.springframework.core.io.Resource;
import org.springframework.core.io.UrlResource;
import org.springframework.core.io.support.EncodedResource;
import org.springframework.core.io.support.PropertiesLoaderUtils;
import org.springframework.core.io.support.SpringFactoriesLoader;
import org.springframework.security.crypto.encrypt.Encryptors;
import org.springframework.security.crypto.encrypt.TextEncryptor;
import org.springframework.util.ClassUtils;
import org.springframework.util.ResourceUtils;

import io.github.luversof.boot.security.crypto.encrypt.BlueskyTextEncryptor;
import io.github.luversof.boot.security.crypto.encrypt.DelegatingTextEncryptor;
import io.github.luversof.boot.security.crypto.encrypt.DelegatingTextEncryptor.LoadedEncryptors;

/**
 * 앱 전체가 함께 쓰는 {@link DelegatingTextEncryptor} 를 제공한다.
 *
 * <p>설정 복호화({@code DecryptEnvironmentPostProcessor}), {@code DecryptPropertySourceFactory},
 * connection-info 리더, dev-check 화면이 모두 같은 인스턴스를 쓴다. 따라서 {@code main} 에서 {@code
 * getDelegatingTextEncryptor().addTextEncryptor(...)} 로 추가한 encryptor 를 어디서나 쓸 수 있다.
 *
 * <p>encryptor 는 두 곳에서 온다.
 *
 * <ol>
 *   <li>{@code META-INF/spring.factories} 에 등록한 {@link BlueskyTextEncryptor}. 인스턴스를 만들 때 바로 쓴다.
 *   <li>{@value #CONFIG_PROPERTY} 시스템 프로퍼티 또는 {@value #CONFIG_ENV} 환경변수가 가리키는 설정. 처음 필요할 때 읽는다(파일,
 *       디렉터리, {@code classpath:}, {@code http(s):}). 같은 id 면 설정이 spring.factories 를 덮어쓴다.
 * </ol>
 *
 * <p>코드에 기본 키는 없다. 설정이 없으면 암호화와 복호화를 할 수 없다.
 */
public final class TextEncryptorFactories {

  /** 설정 위치를 지정하는 시스템 프로퍼티. */
  public static final String CONFIG_PROPERTY = "bluesky-boot.crypto.config";

  /** 설정 위치를 지정하는 환경변수. */
  public static final String CONFIG_ENV = "BLUESKY_BOOT_CRYPTO_CONFIG";

  static final String KEY_PREFIX = "bluesky-boot.crypto.";

  static final String DEFAULT_ENCRYPTOR_ID_KEY = KEY_PREFIX + "default-encryptor-id";

  private static final Pattern ENCRYPTOR_KEY =
      Pattern.compile(Pattern.quote(KEY_PREFIX) + "(.+)\\.(encryptor|password|salt)");

  private static final String DEFAULT_TEXT_ENCRYPTOR_ID = "text";

  private static final Logger log = LoggerFactory.getLogger(TextEncryptorFactories.class);

  // double-checked locking 용 참조이고 DelegatingTextEncryptor 는 final 필드와 ConcurrentHashMap 으로 스레드 안전함
  private static volatile DelegatingTextEncryptor delegatingTextEncryptor; // NOSONAR java:S3077

  /** 설정 서버가 연결만 받고 답하지 않아도 앱 기동이 끝없이 멈추지 않게 한다. */
  private static final int HTTP_TIMEOUT_MILLIS = 10_000;

  private static volatile boolean configMissing;

  // 마지막으로 읽지 못한 위치. 읽히면 지운다
  private static volatile String unreadableLocation;

  private TextEncryptorFactories() {}

  /** 앱 전체가 함께 쓰는 인스턴스. 처음 부를 때 한 번 만든다. 설정은 처음 필요할 때 읽는다. */
  public static DelegatingTextEncryptor getDelegatingTextEncryptor() {
    var cached = delegatingTextEncryptor;
    if (cached != null) {
      return cached;
    }
    synchronized (TextEncryptorFactories.class) {
      if (delegatingTextEncryptor == null) {
        delegatingTextEncryptor =
            createFromBlueskyTextEncryptors(
                SpringFactoriesLoader.loadFactories(
                    BlueskyTextEncryptor.class, BlueskyTextEncryptor.class.getClassLoader()),
                TextEncryptorFactories::configLocation);
      }
      return delegatingTextEncryptor;
    }
  }

  public static DelegatingTextEncryptor createDelegatingTextEncryptor(
      String defaultTextEncryptorId, TextEncryptor textEncryptor) {
    return new DelegatingTextEncryptor(
        defaultTextEncryptorId, Map.of(defaultTextEncryptorId, textEncryptor));
  }

  public static DelegatingTextEncryptor createDelegatingTextEncryptor(
      String defaultTextEncryptorId, Map<String, TextEncryptor> textEncryptorMap) {
    return new DelegatingTextEncryptor(defaultTextEncryptorId, textEncryptorMap);
  }

  static DelegatingTextEncryptor createFromBlueskyTextEncryptors(
      List<BlueskyTextEncryptor> blueskyTextEncryptorList, Supplier<String> configLocation) {
    var factoriesDefaultId =
        blueskyTextEncryptorList.stream()
            .filter(BlueskyTextEncryptor::isDefaultEncryptor)
            .findFirst()
            .or(() -> blueskyTextEncryptorList.stream().findFirst())
            .map(BlueskyTextEncryptor::getEncryptorId)
            .orElse(null);
    Map<String, TextEncryptor> factoriesMap =
        blueskyTextEncryptorList.stream()
            .collect(
                Collectors.toMap(
                    BlueskyTextEncryptor::getEncryptorId,
                    blueskyTextEncryptor -> blueskyTextEncryptor));
    return new DelegatingTextEncryptor(
        factoriesDefaultId,
        factoriesMap,
        () -> {
          var loaded = load(configLocation.get());
          // spring.factories 도 설정의 기본 id 도 없으면 text 를 기본으로 쓴다
          if (loaded.defaultTextEncryptorId() == null
              && factoriesDefaultId == null
              && loaded.textEncryptorMap().containsKey(DEFAULT_TEXT_ENCRYPTOR_ID)) {
            return new LoadedEncryptors(DEFAULT_TEXT_ENCRYPTOR_ID, loaded.textEncryptorMap());
          }
          return loaded;
        });
  }

  /** Spring Environment 가 만들어지기 전에 쓰이므로 시스템 프로퍼티와 환경변수를 직접 읽는다. */
  static String configLocation() {
    var value = System.getProperty(CONFIG_PROPERTY);
    if (value == null || value.isBlank()) {
      value = System.getenv(CONFIG_ENV);
    }
    return value == null || value.isBlank() ? null : value.trim();
  }

  static LoadedEncryptors load(String location) {
    if (location == null) {
      configMissing = true;
      warnIfConfigMissing();
      return new LoadedEncryptors(null, Map.of());
    }
    Map<String, String> settings;
    try {
      settings = readSettings(location);
    } catch (IOException | UncheckedIOException e) {
      unreadableLocation = location;
      var cause =
          e instanceof UncheckedIOException unchecked ? unchecked.getCause() : (IOException) e;
      // UncheckedIOException 이어야 DelegatingTextEncryptor.isEncrypted 가 기동을 깨지 않는다
      throw new UncheckedIOException("Cannot read text encryptor settings from " + location, cause);
    }
    unreadableLocation = null;
    var loaded = toEncryptors(settings);
    // config server 는 application 이름이 틀려도 200 을 주므로 여기서 알려 주지 않으면 암호문이 조용히 남는다
    if (loaded.textEncryptorMap().isEmpty() && loaded.defaultTextEncryptorId() == null) {
      throw new IllegalStateException("No " + KEY_PREFIX + "<id>.* settings found in " + location);
    }
    return loaded;
  }

  /** 설정이 필요했는데 위치가 없었거나 읽지 못했으면 경고한다. 기동 중에 남긴 경고는 사라지므로 로그가 준비된 뒤 다시 부른다. */
  public static void warnIfConfigMissing() {
    if (configMissing) {
      log.warn(
          "{} ({}) is not set: no text encryptor is configured and encrypted values stay as they are",
          CONFIG_PROPERTY,
          CONFIG_ENV);
    }
    var unreadable = unreadableLocation;
    if (unreadable != null) {
      log.warn(
          "Cannot read text encryptor settings from {}: values that look encrypted stay as they are",
          unreadable);
    }
  }

  /** 디렉터리면 파일 이름이 키, 내용이 값이다(k8s Secret 을 키별로 마운트한 모양). 아니면 properties 로 읽는다. */
  static Map<String, String> readSettings(String location) throws IOException {
    var resource = resource(location, HTTP_TIMEOUT_MILLIS);
    if (resource.isFile() && Files.isDirectory(resource.getFile().toPath())) {
      return readDirectory(resource.getFile().toPath());
    }
    var settings = new HashMap<String, String>();
    PropertiesLoaderUtils.loadProperties(new EncodedResource(resource, StandardCharsets.UTF_8))
        .forEach((key, value) -> settings.put(key.toString(), value.toString()));
    return settings;
  }

  static Resource resource(String location, int httpTimeoutMillis) throws IOException {
    if (!ResourceUtils.isUrl(location)) {
      return new FileSystemResource(location);
    }
    if (!location.startsWith("http")) {
      return new DefaultResourceLoader().getResource(location);
    }
    return new UrlResource(location) {
      @Override
      protected void customizeConnection(URLConnection connection) throws IOException {
        super.customizeConnection(connection);
        connection.setConnectTimeout(httpTimeoutMillis);
        connection.setReadTimeout(httpTimeoutMillis);
      }
    };
  }

  private static Map<String, String> readDirectory(Path directory) throws IOException {
    var settings = new HashMap<String, String>();
    try (var files = Files.list(directory)) {
      for (var file : files.toList()) {
        var name = file.getFileName().toString();
        // k8s 가 만드는 ..data·..<timestamp> 는 실제 값이 아니다
        if (name.startsWith("..") || !Files.isRegularFile(file)) {
          continue;
        }
        settings.put(name, Files.readString(file, StandardCharsets.UTF_8).stripTrailing());
      }
    }
    return settings;
  }

  static LoadedEncryptors toEncryptors(Map<String, String> settings) {
    var ids = new TreeSet<String>();
    settings.keySet().stream()
        .map(ENCRYPTOR_KEY::matcher)
        .filter(Matcher::matches)
        .forEach(matcher -> ids.add(matcher.group(1)));

    var textEncryptorMap = new HashMap<String, TextEncryptor>();
    for (var id : ids) {
      if (!DelegatingTextEncryptor.LAZY_LOAD_ID_PATTERN.matcher(id).matches()
          || DelegatingTextEncryptor.SPRING_CLOUD_CIPHER_ID.equals(id)) {
        throw new IllegalStateException(
            "Invalid text encryptor id "
                + id
                + ": use letters, digits, '-' or '_' starting with a letter, except "
                + DelegatingTextEncryptor.SPRING_CLOUD_CIPHER_ID);
      }
      textEncryptorMap.put(
          id,
          create(
              id,
              settings.get(KEY_PREFIX + id + ".encryptor"),
              settings.get(KEY_PREFIX + id + ".password"),
              settings.get(KEY_PREFIX + id + ".salt")));
    }
    var defaultId = settings.get(DEFAULT_ENCRYPTOR_ID_KEY);
    return new LoadedEncryptors(
        defaultId == null || defaultId.isBlank() ? null : defaultId.trim(), textEncryptorMap);
  }

  /**
   * {@code text}·{@code delux} 는 Spring 내장, 그 밖은 {@link TextEncryptor} 를 구현한 클래스 이름이다. 생략하면 text.
   */
  static TextEncryptor create(String id, String encryptor, String password, String salt) {
    var type = encryptor == null || encryptor.isBlank() ? "text" : encryptor.trim();
    return switch (type) {
      case "text" ->
          Encryptors.text(required(id, "password", password), required(id, "salt", salt));
      case "delux" ->
          Encryptors.delux(required(id, "password", password), required(id, "salt", salt));
      default -> instantiate(id, type, password, salt);
    };
  }

  private static String required(String id, String name, String value) {
    if (value == null || value.isBlank()) {
      throw new IllegalStateException(KEY_PREFIX + id + "." + name + " is required");
    }
    return value;
  }

  /** {@code (String password, String salt)} 생성자가 있으면 쓰고 없으면 인자 없는 생성자를 쓴다. 빠진 값은 null 이다. */
  private static TextEncryptor instantiate(
      String id, String className, String password, String salt) {
    try {
      var type = ClassUtils.forName(className, ClassUtils.getDefaultClassLoader());
      if (!TextEncryptor.class.isAssignableFrom(type)) {
        throw new IllegalStateException(
            className + " (" + KEY_PREFIX + id + ".encryptor) does not implement TextEncryptor");
      }
      return (TextEncryptor) newInstance(type, password, salt);
    } catch (ReflectiveOperationException | LinkageError e) {
      throw new IllegalStateException(
          "Cannot create " + className + " (" + KEY_PREFIX + id + ".encryptor)", e);
    }
  }

  private static Object newInstance(Class<?> type, String password, String salt)
      throws ReflectiveOperationException {
    try {
      return type.getConstructor(String.class, String.class).newInstance(password, salt);
    } catch (NoSuchMethodException _) {
      return type.getConstructor().newInstance();
    }
  }
}
