package io.github.luversof.boot.security.crypto.env;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.EnvironmentPostProcessor;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.context.properties.source.ConfigurationPropertyName;
import org.springframework.boot.context.properties.source.ConfigurationPropertySource;
import org.springframework.boot.context.properties.source.ConfigurationPropertySources;
import org.springframework.core.Ordered;
import org.springframework.core.env.CompositePropertySource;
import org.springframework.core.env.ConfigurableEnvironment;
import org.springframework.core.env.EnumerablePropertySource;
import org.springframework.core.env.MutablePropertySources;
import org.springframework.core.env.PropertySource;
import org.springframework.core.env.PropertySources;
import org.springframework.core.env.StandardEnvironment;
import org.springframework.core.env.SystemEnvironmentPropertySource;

import io.github.luversof.boot.security.crypto.encrypt.DelegatingTextEncryptor;
import io.github.luversof.boot.security.crypto.factory.TextEncryptorFactories;

public class DecryptEnvironmentPostProcessor implements EnvironmentPostProcessor, Ordered {

  private static final Logger log = LoggerFactory.getLogger(DecryptEnvironmentPostProcessor.class);

  /** Name of the decrypted property source. */
  public static final String DECRYPTED_PROPERTY_SOURCE_NAME = "blueskyDecrypted";

  /**
   * 환경변수로 들어온 값을 푼 property source 이름. Spring Boot 는 이름이 이렇게 끝나야 {@code APP_LIST_0_} 를 {@code
   * app.list[0]} 으로 찾는다. 다른 값까지 여기 넣으면 {@code my_client} 같은 키가 {@code my.client} 로도 읽히므로 나눈다.
   */
  public static final String DECRYPTED_SYSTEM_ENVIRONMENT_PROPERTY_SOURCE_NAME =
      DECRYPTED_PROPERTY_SOURCE_NAME
          + "-"
          + StandardEnvironment.SYSTEM_ENVIRONMENT_PROPERTY_SOURCE_NAME;

  /** 환경변수 이름에서 목록 순번. */
  private static final Pattern ENVIRONMENT_INDEX = Pattern.compile("_(\\d+)(?=_|$)");

  // 분리하여 패턴 개선을 할 수 있으나 Spring Cloud의 코드를 그대로 사용한 부분이기 때문에 수정하지 않음
  private static final Pattern COLLECTION_PROPERTY =
      Pattern.compile("(\\S+)?\\[(\\d+)\\](\\.\\S+)?"); // NOSONAR java:S5852 java:S8786

  private final DelegatingTextEncryptor textEncryptor;

  public DecryptEnvironmentPostProcessor() {
    this.textEncryptor = TextEncryptorFactories.getDelegatingTextEncryptor();
  }

  @Override
  public int getOrder() {
    return Ordered.LOWEST_PRECEDENCE;
  }

  @Override
  public void postProcessEnvironment(
      ConfigurableEnvironment environment, SpringApplication application) {

    var propertySources = environment.getPropertySources();
    propertySources.remove(DECRYPTED_PROPERTY_SOURCE_NAME);
    propertySources.remove(DECRYPTED_SYSTEM_ENVIRONMENT_PROPERTY_SOURCE_NAME);

    var properties = merge(propertySources);
    var environmentVariables = environmentVariableNames(propertySources);
    // merge 는 키를 글자 그대로 비교하므로 APP_SECRET, app.clientSecret 처럼 다른 표기로 덮어쓴 값은 여기서 찾는다
    var sources = ConfigurationPropertySources.from(propertySources);
    properties.replaceAll(
        (key, value) -> effectiveValue(sources, key, environmentVariables.contains(key), value));
    decrypt(properties);

    var decryptedEnvironment = new LinkedHashMap<>(properties);
    decryptedEnvironment.keySet().retainAll(environmentVariables);
    properties.keySet().removeAll(environmentVariables);
    addFirst(propertySources, DECRYPTED_PROPERTY_SOURCE_NAME, properties);
    addFirst(
        propertySources, DECRYPTED_SYSTEM_ENVIRONMENT_PROPERTY_SOURCE_NAME, decryptedEnvironment);

    // 지금은 Spring Boot 가 로그를 막아 두어 경고가 사라지므로 로그가 준비된 뒤에 남긴다
    if (application != null) {
      application.addInitializers(context -> TextEncryptorFactories.warnIfConfigMissing());
    }
  }

  private static void addFirst(
      MutablePropertySources propertySources, String name, Map<String, Object> properties) {
    if (!properties.isEmpty()) {
      propertySources.addFirst(new SystemEnvironmentPropertySource(name, properties));
    }
  }

  private static Set<String> environmentVariableNames(PropertySources propertySources) {
    var names = new HashSet<String>();
    for (var source : propertySources) {
      if (source instanceof SystemEnvironmentPropertySource environment) {
        Collections.addAll(names, environment.getPropertyNames());
      }
    }
    return names;
  }

  /** 자리표시자는 풀지 않는다. 풀면 {@code ${...}} 가 가리키는 암호문이 값 중간에 박힌다. */
  private static Object effectiveValue(
      Iterable<ConfigurationPropertySource> sources,
      String key,
      boolean environmentVariable,
      Object mergedValue) {
    var name =
        environmentVariable
            ? ConfigurationPropertyName.adapt(
                ENVIRONMENT_INDEX.matcher(key).replaceAll("[$1]"), '_')
            : ConfigurationPropertyName.adapt(key, '.');
    for (var source : sources) {
      // 한 source 안에 대소문자만 다른 키가 있을 수 있어 글자 그대로를 먼저 찾는다
      var value = ((PropertySource<?>) source.getUnderlyingSource()).getProperty(key);
      if (value != null) {
        return value;
      }
      var property = source.getConfigurationProperty(name);
      if (property != null) {
        return property.getValue();
      }
    }
    return mergedValue;
  }

  private static boolean isCollection(PropertySource<?> source, String key) {
    return COLLECTION_PROPERTY.matcher(key).matches()
        || (source instanceof SystemEnvironmentPropertySource
            && ENVIRONMENT_INDEX.matcher(key).find());
  }

  protected Map<String, Object> merge(PropertySources propertySources) {
    var properties = new LinkedHashMap<String, Object>();
    var sources = new ArrayList<PropertySource<?>>();
    for (var source : propertySources) {
      sources.add(0, source);
    }
    for (var source : sources) {
      merge(source, properties);
    }
    return properties;
  }

  protected void merge(PropertySource<?> source, Map<String, Object> properties) {
    if (source instanceof CompositePropertySource compositePropertySource) {
      mergeCompositePropertySource(compositePropertySource, properties);
    } else if (source instanceof EnumerablePropertySource<?> enumerablePropertySource) {
      mergeEnumerablePropertySource(enumerablePropertySource, properties);
    }
  }

  private void mergeCompositePropertySource(
      CompositePropertySource source, Map<String, Object> properties) {
    var sources = new ArrayList<PropertySource<?>>(source.getPropertySources());
    for (var nested : sources.reversed()) {
      merge(nested, properties);
    }
  }

  private void mergeEnumerablePropertySource(
      EnumerablePropertySource<?> source, Map<String, Object> properties) {
    var otherCollectionProperties = new LinkedHashMap<String, Object>();
    boolean sourceHasDecryptedCollection = false;

    for (String key : source.getPropertyNames()) {
      var property = source.getProperty(key);
      if (property != null) {
        String value = property.toString();

        if (textEncryptor.isEncrypted(value)) {
          properties.put(key, value);
          if (isCollection(source, key)) {
            sourceHasDecryptedCollection = true;
          }
        } else if (isCollection(source, key)) {
          // put non-encrypted properties so merging of index properties
          // happens correctly
          // and drop a lower encrypted value this higher plain value overrides
          properties.remove(key);
          otherCollectionProperties.put(key, value);
        } else {
          // override previously encrypted with non-encrypted property
          properties.remove(key);
        }
      }
    }
    // copy all indexed properties even if not encrypted
    if (sourceHasDecryptedCollection && !otherCollectionProperties.isEmpty()) {
      properties.putAll(otherCollectionProperties);
    }
  }

  protected void decrypt(Map<String, Object> properties) {
    properties.replaceAll((key, value) -> {
      String valueString = value.toString();
      if (!textEncryptor.isEncrypted(valueString)) {
        return value;
      }
      return decrypt(key, valueString);
    });
  }

  protected String decrypt(String key, String original) {
    String value = original;
    try {
      value = textEncryptor.decrypt(value);
      log.debug("Decrypted: key={}", key);
      return value;
    } catch (RuntimeException e) {
      throw new IllegalStateException("Cannot decrypt: key=" + key, e);
    }
  }
}
