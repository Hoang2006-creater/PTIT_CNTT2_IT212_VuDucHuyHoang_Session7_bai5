1. Mô tả ngắn gọn ý đồ thiết kế

Mục tiêu của quy trình là xây dựng một lớp SecurityDecryptor dùng để giải mã mật khẩu cơ sở dữ liệu được mã hóa bằng AES trong Java 17. Khi thiết kế prompt, cần yêu cầu AI không chỉ sinh mã giải mã mà còn phải xử lý các tình huống lỗi bảo mật phổ biến như chuỗi mã hóa rỗng, khóa giải mã bị null hoặc sai khóa. Hệ thống phải ném ngoại lệ tùy chỉnh DecryptionException, ghi log an toàn (không ghi mật khẩu hoặc khóa bí mật vào log) và cung cấp bộ kiểm thử JUnit 5 để xác minh các trường hợp thành công và thất bại. Cách tiếp cận này giúp đảm bảo tính bảo mật, độ tin cậy và khả năng bảo trì của module.

2. Nội dung Prompt gửi AI

Bạn hãy đóng vai trò là một Senior Java Security Engineer.

Nhiệm vụ của bạn là xây dựng module SecurityDecryptor cho ứng dụng tài chính.

Yêu cầu kỹ thuật
Ngôn ngữ: Java 17
Chỉ sử dụng thư viện bảo mật mặc định của Java (javax.crypto)
Tạo lớp SecurityDecryptor
Tạo phương thức:
String decrypt(String encryptedPassword, String secretKey)
Chức năng
Nhận chuỗi mật khẩu đã được mã hóa AES dưới dạng Base64.
Giải mã và trả về mật khẩu gốc.
Sử dụng AES với SecretKeySpec.
Ràng buộc bảo mật
Không ghi mật khẩu gốc hoặc secretKey ra log.
Tạo ngoại lệ tùy chỉnh:
public class DecryptionException extends Exception
Nếu xảy ra lỗi bảo mật phải ném DecryptionException.
Kịch bản What-if

Hãy phân tích và xử lý các tình huống sau:

What-if 1

encryptedPassword là null hoặc chuỗi rỗng.

Yêu cầu:

Không cho phép xử lý tiếp.
Ném DecryptionException với thông báo phù hợp.
What-if 2

secretKey là null hoặc rỗng.

Yêu cầu:

Không giải mã.
Ném DecryptionException.
What-if 3

secretKey sai dẫn đến lỗi giải mã.

Yêu cầu:

Bắt BadPaddingException.
Bắt InvalidKeyException.
Ghi log cảnh báo an toàn.
Không log dữ liệu nhạy cảm.
What-if 4

Chuỗi Base64 không hợp lệ.

Yêu cầu:

Bắt IllegalArgumentException.
Chuyển đổi thành DecryptionException.
Logging

Sử dụng SLF4J.

Ví dụ:

log.warn("Password decryption failed due to invalid key.");

Không được ghi:

log.error("Password = {}", password);
log.error("Key = {}", secretKey);
Unit Test

Sinh đầy đủ JUnit 5 test case cho:

decrypt thành công
encryptedPassword null
encryptedPassword rỗng
secretKey null
secretKey rỗng
Base64 không hợp lệ
secretKey sai
Đầu ra
Phân tích thiết kế.
Mã nguồn Java hoàn chỉnh.
Mã nguồn DecryptionException.
Bộ JUnit 5 test case.
Giải thích các cơ chế bảo mật đã áp dụng.
3. Minh chứng thực tế (Log chat dạng text)
Prompt gửi AI
Bạn hãy đóng vai trò là một Senior Java Security Engineer.

Nhiệm vụ của bạn là xây dựng module SecurityDecryptor cho ứng dụng tài chính.

Tạo lớp SecurityDecryptor với phương thức:

String decrypt(String encryptedPassword, String secretKey)

Sử dụng Java 17 và javax.crypto.

What-if:
- encryptedPassword null hoặc rỗng
- secretKey null hoặc rỗng
- secretKey sai
- Base64 không hợp lệ

Yêu cầu:
- Bắt BadPaddingException
- Bắt InvalidKeyException
- Ném DecryptionException
- Ghi log an toàn
- Không log password hoặc secretKey

Sinh đầy đủ mã nguồn Java và JUnit 5 test case.
Phản hồi AI (rút gọn)
Root Cause Analysis:

1. encryptedPassword null hoặc rỗng:
   -> DecryptionException("Encrypted password must not be empty")

2. secretKey null hoặc rỗng:
   -> DecryptionException("Secret key must not be empty")

3. BadPaddingException:
   -> Có khả năng sai key hoặc dữ liệu mã hóa không khớp.

4. InvalidKeyException:
   -> Khóa AES không hợp lệ.

5. IllegalArgumentException:
   -> Base64 không hợp lệ.

Logging:
log.warn("Password decryption failed due to invalid key.");
log.warn("Invalid encrypted payload supplied.");
4. Mã nguồn Java sinh ra
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.crypto.BadPaddingException;
import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;
import java.security.InvalidKeyException;
import java.util.Base64;

public class SecurityDecryptor {

    private static final Logger log =
            LoggerFactory.getLogger(SecurityDecryptor.class);

    public String decrypt(
            String encryptedPassword,
            String secretKey)
            throws DecryptionException {

        if (encryptedPassword == null ||
                encryptedPassword.isBlank()) {
            throw new DecryptionException(
                    "Encrypted password must not be empty");
        }

        if (secretKey == null ||
                secretKey.isBlank()) {
            throw new DecryptionException(
                    "Secret key must not be empty");
        }

        try {

            SecretKeySpec key =
                    new SecretKeySpec(
                            secretKey.getBytes(),
                            "AES"
                    );

            Cipher cipher =
                    Cipher.getInstance("AES");

            cipher.init(
                    Cipher.DECRYPT_MODE,
                    key
            );

            byte[] decoded =
                    Base64.getDecoder()
                            .decode(encryptedPassword);

            return new String(
                    cipher.doFinal(decoded)
            );

        } catch (BadPaddingException e) {

            log.warn(
                    "Password decryption failed due to invalid key."
            );

            throw new DecryptionException(
                    "Unable to decrypt password",
                    e
            );

        } catch (InvalidKeyException e) {

            log.warn(
                    "Invalid key supplied for decryption."
            );

            throw new DecryptionException(
                    "Invalid decryption key",
                    e
            );

        } catch (IllegalArgumentException e) {

            log.warn(
                    "Invalid encrypted payload supplied."
            );

            throw new DecryptionException(
                    "Invalid Base64 input",
                    e
            );

        } catch (Exception e) {

            throw new DecryptionException(
                    "Unexpected decryption error",
                    e
            );
        }
    }
}
public class DecryptionException extends Exception {

    public DecryptionException(String message) {
        super(message);
    }

    public DecryptionException(
            String message,
            Throwable cause) {
        super(message, cause);
    }
}
JUnit 5 Test
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class SecurityDecryptorTest {

    private final SecurityDecryptor decryptor =
            new SecurityDecryptor();

    @Test
    void shouldThrowWhenPasswordIsNull() {

        assertThrows(
                DecryptionException.class,
                () -> decryptor.decrypt(
                        null,
                        "1234567890123456"
                )
        );
    }

    @Test
    void shouldThrowWhenPasswordIsEmpty() {

        assertThrows(
                DecryptionException.class,
                () -> decryptor.decrypt(
                        "",
                        "1234567890123456"
                )
        );
    }

    @Test
    void shouldThrowWhenKeyIsNull() {

        assertThrows(
                DecryptionException.class,
                () -> decryptor.decrypt(
                        "ABC",
                        null
                )
        );
    }

    @Test
    void shouldThrowWhenKeyIsEmpty() {

        assertThrows(
                DecryptionException.class,
                () -> decryptor.decrypt(
                        "ABC",
                        ""
                )
        );
    }

    @Test
    void shouldThrowForInvalidBase64() {

        assertThrows(
                DecryptionException.class,
                () -> decryptor.decrypt(
                        "@@@###",
                        "1234567890123456"
                )
        );
    }
}