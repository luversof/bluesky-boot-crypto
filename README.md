# bluesky-boot-crypto

<!--
bluesky-boot-cryto는 spring boot 기반 프로젝트에서 properties의 값을 암호화 하기 위한 기능을 제공하는 라이브러리입니다.

사용자가 각자가 구현한 TextEncryptor를  추가하여 사용할 수 있으며 이전에 사용한 TextEncryptor의 암호화 처리도 유지하여 사용이 가능하도록 여러 개의 TextEncryptor를 관리할 수 있습니다.

암호화된 값은 `{textEncryptorId}암호화된값`  과 같은 형태로 저장되며 prefix 값으로 어떤 textEncryptor를 사용하여 복호화 할지 판단합니다.

spring-security에서 사용하는 DelegatingPasswordEncoder의 암호화 방식 그대로 DelegatingTextEncryptor로 구현하였습니다.
-->

bluesky-boot-cryto is a library that provides functionality for encrypting values of properties in spring boot based projects.

It allows users to add their own implemented TextEncryptor and use it, and it can manage multiple TextEncryptors for use by preserving the encryption processing of previously used `TextEncryptors` .

The encrypted value is stored in a form like `{textEncryptorId}encryptedvalue` and a prefix value determines which textEncryptor to use to decrypt it.

The encryption method of DelegatingPasswordEncoder used by spring-security is implemented as DelegatingTextEncryptor.

**Prerequisites**

- [Java 25](https://openjdk.java.net/)
- [Spring Boot 4.2](https://spring.io/)

## settings

### maven dependencies

<!--
maven dependencies를 추가하면 제공되는 `DecryptEnvironmentPostProcessor` 가 설정됩니다.
-->

Adding the maven dependencies will set up the provided `DecryptEnvironmentPostProcessor` .


```pom.xml
<dependencies>
    <dependency>
        <groupId>io.github.luversof</groupId>
        <artifactId>bluesky-boot-crypto</artifactId> 
        <version>${currentVersion}</version> 
    </dependency>
</dependencies>
```

## usage

<!--
코드에 기본 키는 없습니다. 처음 사용할 때 password·salt 를 직접 정해 설정 위치에 두어야 합니다.
설정이 없으면 암호화할 수 없고, `{text}...` 같은 값은 복호화되지 않은 채 그대로 남습니다(WARN 로그).
키 값은 repo 에 커밋되는 파일에 적지 마세요.
-->

There is no default key in the code. Before first use, choose your own password and salt and put them in a settings location.
Without settings nothing can be encrypted, and values like `{text}...` stay as they are (a WARN is logged).
Never write key values in files committed to a repository.

### settings location

<!--
설정 위치는 시스템 프로퍼티나 환경변수 하나로 지정합니다.
Spring Environment 보다 먼저 쓰이므로 `application.properties` 에 적으면 읽히지 않습니다.
-->

Point to the settings with one system property or environment variable.
The settings are needed before the Spring Environment exists, so they are not read from `application.properties`.

| system property | environment variable |
| ------------- | ------------- |
| `bluesky-boot.crypto.config` | `BLUESKY_BOOT_CRYPTO_CONFIG` |

| location | example | read as |
| ------------- | ------------- | ------------- |
| file path | `/etc/bluesky-crypto/crypto.properties` | properties |
| directory | `/etc/bluesky-crypto` | each file name is a key and its content the value, like a k8s Secret mounted as a volume. Entries starting with `..` are skipped |
| `classpath:` | `classpath:crypto-test.properties` | properties |
| `http:` / `https:` | `http://localhost:30101/master/bluesky-boot-crypto-default.properties` | properties, e.g. the Spring Cloud Config Server `/{label}/{application}-{profile}.properties` endpoint |

### settings keys

<!--
encryptor 마다 `bluesky-boot.crypto.<id>.` 로 시작하는 키를 둡니다. 다른 설정이 섞여 있어도 이 접두사가 붙은 키만 읽습니다.
-->

Each encryptor has keys starting with `bluesky-boot.crypto.<id>.`. Other settings in the same source are ignored.

```properties
# the default encryptor
bluesky-boot.crypto.text.password=...
bluesky-boot.crypto.text.salt=...

# more encryptors, any number
bluesky-boot.crypto.text2.encryptor=delux
bluesky-boot.crypto.text2.password=...
bluesky-boot.crypto.text2.salt=...

# the id encrypt() uses
bluesky-boot.crypto.default-encryptor-id=text2
```

| key | meaning | when omitted |
| ------------- | ------------- | ------------- |
| `bluesky-boot.crypto.<id>.encryptor` | `text` (`Encryptors.text`), `delux` (`Encryptors.delux`) or the name of a class implementing `TextEncryptor`. The class is created with a `(String password, String salt)` constructor, or a no-argument one | `text` |
| `bluesky-boot.crypto.<id>.password` | password | required for `text` and `delux`, `null` for a class |
| `bluesky-boot.crypto.<id>.salt` | salt, hex for `text` and `delux` (e.g. `openssl rand -hex 8`) | required for `text` and `delux`, `null` for a class |
| `bluesky-boot.crypto.default-encryptor-id` | the id `encrypt()` uses | the default `spring.factories` encryptor, else `text` |

<!--
id 는 영문자로 시작하고 영문자·숫자·`-`·`_` 만 씁니다. `cipher` 는 Spring Cloud Config 몫이라 쓸 수 없습니다.
같은 id 가 `spring.factories` 에도 있으면 설정이 이기고, 코드에서 `addTextEncryptor` 로 추가한 것은 설정이 덮어쓰지 않습니다.
-->

An id starts with a letter and uses letters, digits, `-` and `_` only. `cipher` is reserved for Spring Cloud Config.
Settings win over a `spring.factories` encryptor with the same id, and never replace one added with `addTextEncryptor` in code.

### lazy loading

<!--
설정은 처음 필요할 때 읽습니다. `encrypt()` 를 부르거나, 아직 모르는 id 의 `{id}값` 을 만났을 때입니다.
읽기에 실패하면 그 호출만 실패하고 다음 호출에서 다시 읽습니다. `http(s):` 는 10초 동안 답이 없으면 실패합니다.
단 설정 복호화는 읽기에 실패해도 `{baseUrl}` 같은 다른 라이브러리 값은 그대로 두고 기동 뒤 경고를 남깁니다. `text`·`delux` 암호문 모양(16진수 64자 이상)의 값이 있으면 기동을 멈춥니다. 직접 만든 encryptor 의 암호문은 구분할 수 없어 경고만 남습니다.
읽은 설정에 encryptor 가 하나도 없으면(예: config server URL 의 application 이름 오타) 위치를 알려 주며 실패합니다.
`{cipher}`(Spring Cloud Config), `{0}` 같은 자리표시자, JSON 값으로는 읽지 않습니다.
그래서 기동 시점 설정에 이 라이브러리의 암호문이 없는 앱(예: 설정 URL 을 내려주는 config server 자신)은 그 URL 이 아직 응답하지 않아도 뜹니다.
-->

Settings are read the first time they are needed: on `encrypt()`, or when a `{id}value` with an unknown id shows up.
If reading fails, only that call fails and the next call reads again. An `http(s):` location fails after 10 seconds without an answer.
Settings decryption is the exception: when reading fails, values of other libraries such as `{baseUrl}` stay as they are and a warning is logged after startup. A value shaped like `text` or `delux` output (64 or more hex characters) still stops startup. Output of a custom encryptor class cannot be told apart, so it only gets the warning.
Settings without any encryptor, for example after a typo in the application name of a config server URL, fail with the location in the message.
`{cipher}` (Spring Cloud Config), placeholders such as `{0}` and JSON values do not trigger a read.
So an app with no values of this library in its startup settings, such as the config server that serves the settings URL, starts even when that URL does not answer yet.

### k8s

<!--
Secret 을 키별로 만들어 디렉터리로 마운트하고 그 디렉터리를 지정합니다.
-->

Create a Secret with one key per setting, mount it as a directory and point to that directory.

```powershell
kubectl create secret generic bluesky-crypto --from-literal=bluesky-boot.crypto.text.password=... --from-literal=bluesky-boot.crypto.text.salt=...
```

```yaml
containers:
  - env:
      - { name: BLUESKY_BOOT_CRYPTO_CONFIG, value: /etc/bluesky-crypto }
    volumeMounts:
      - { name: bluesky-crypto, mountPath: /etc/bluesky-crypto, readOnly: true }
volumes:
  - name: bluesky-crypto
    secret: { secretName: bluesky-crypto }
```

<!--
사용하려는 `TextEncryptor` 가 있다면 application 시작 전에 앱 전체가 함께 쓰는 `TextEncryptorFactories.getDelegatingTextEncryptor()` 에 추가하면 됩니다.
설정 복호화, `DecryptPropertySourceFactory`, connection-info, dev-check 화면이 모두 같은 인스턴스를 씁니다.

기본 encryptor 를 바꾸려면 `META-INF/spring.factories` 에 `BlueskyTextEncryptor` 구현을 등록하고 하나에 `isDefaultEncryptor()` 를 true 로 두면 됩니다.
-->

If you have a `TextEncryptor` that you want to use, add it to the shared `TextEncryptorFactories.getDelegatingTextEncryptor()` before starting your application.
Property decryption, `DecryptPropertySourceFactory`, connection-info and the dev-check pages all use that same instance.

To change the default encryptor, register `BlueskyTextEncryptor` implementations in `META-INF/spring.factories` and return true from `isDefaultEncryptor()` on one of them.


```java
@SpringBootApplication
public class Application {
	public static void main(String[] args) throws Throwable {
		TextEncryptorFactories.getDelegatingTextEncryptor().addTextEncryptor("encryptorId", encryptor);
		SpringApplication.run(Application.class, args);
	}
}
```


<!--
properties에 textEncryptor로 암호화된 값을 추가하면 됩니다.

위에서 만든 textEncryptor로 암호화합니다.
-->

You can do this by adding the value encrypted with textEncryptor to properties.

Encrypt it with the textEncryptor you created above.

```java
var delegatingTextEncryptor = TextEncryptorFactories.getDelegatingTextEncryptor();
var encryptedStr = delegatingTextEncryptor.encrypt("someValue");
```

<!--
delegatingTextEncryptor로 암호화한 값은 `{encryptorId}암호화된값` 과 같은 형태로 되어있습니다.

예를 들어 아래와 같이 테스트를 하면
-->

The value encrypted with delegatingTextEncryptor looks like this: `{encryptorId}encrypted value` .

For example, if you run the test below:

```java
@Test
void encryptTest() {
	var text = "test text!!!";
	var encryptor = TextEncryptorFactories.getDelegatingTextEncryptor();
	var encryptText = encryptor.encrypt(text);
	log.debug("encryptText : {}", encryptText);
	var decryptText = encryptor.decrypt(encryptText);
	log.debug("decryptText : {}, {}", text.equals(decryptText), decryptText);
}
```

<!--
아래와 같은 결과를 확인할 수 있습니다.
-->

You can see the results below.

```
encryptText : {text}07d9e2cf09288e43b8d706a2bdcfcee95490fb91f022056fc6d523ff3fc1d3f50aa4c1ae078761c285a03257049cd62d
decryptText : true, test text!!!
```

<!--
이렇게 암호화된 값을 properties에 사용하면 됩니다.
-->

You can use these encrypted values in properties.

```properties
someValue={text}07d9e2cf09288e43b8d706a2bdcfcee95490fb91f022056fc6d523ff3fc1d3f50aa4c1ae078761c285a03257049cd62d
```
<!--
각 properties의 암호화된 value는 그대로 유지되며 복호화된 값은 별도의 properties로 저장되어 우선 호출되어 사용됩니다.

actuator를 사용한 경우 `/actuator/env` 에서 암호화 값의 처리를 확인할 수 있습니다.
-->

The encrypted value of each property remains intact, and the decrypted value is stored as a separate property and is called and used first.

If you used actuator, you can see the handling of encrypted values in `/actuator/env`.

<!--

Spring Boot application이 시작될때 `DecryptEnvironmentPostProcessor` 가 실행되는 시점(prepareEnvironment 단계)에 각 개별 프로젝트가 `@PropertySource` 로 지정한 properties는 로드되지 않습니다.
(prepareContext 단계에 로드되며 prepareEnvironment 단계 이후입니다.)

따라서 `@PropertySource` 로 호출된 properties 에서 암호화를 사용하는 경우 복호화를 위해 bluesky-boot-crypto 가 제공하는 `DecryptPropertySourceFactory` 를 지정해야 합니다.
-->


```java
@Configuration
@PropertySource(value = "classpath:data-mongodb-webcontents-${net-profile}.properties", factory = DecryptPropertySourceFactory.class)
public class SomeConfiguration {

}
```

## version history

| version | prerequisites |
| ------------- | ------------- |
| 3.1.0 | Java 17, Spring Boot 3.1.0 |
| 3.4.0 | Java 17, Spring Boot 3.4.0 |
| 4.1.0 | Java 25, Spring Boot 4.1 |
| 4.2.0 | Java 25, Spring Boot 4.2. No default key: settings come from `bluesky-boot.crypto.config` |