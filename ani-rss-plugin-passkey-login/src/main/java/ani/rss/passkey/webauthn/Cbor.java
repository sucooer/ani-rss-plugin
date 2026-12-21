package ani.rss.passkey.webauthn;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 最小 CBOR 解码器，仅用于解析 WebAuthn 的 attestationObject、authenticatorData 中的 COSE Key。
 * 支持确定长度与不定长度编码。
 */
public final class Cbor {

    /**
     * 不定长度项的结束标记
     */
    public static final Object BREAK = new Object() {
        @Override
        public String toString() {
            return "BREAK";
        }
    };

    private Cbor() {
    }

    public static final class Reader {
        private final byte[] data;
        private int pos;
        private final int end;

        public Reader(byte[] data, int offset) {
            this(data, offset, data.length);
        }

        public Reader(byte[] data, int offset, int length) {
            if (data == null) {
                throw new IllegalArgumentException("CBOR 数据为空");
            }
            if (offset < 0 || offset > data.length) {
                throw new IllegalArgumentException("CBOR 偏移越界");
            }
            this.data = data;
            this.pos = offset;
            this.end = Math.min(data.length, offset + length);
        }

        public int position() {
            return pos;
        }

        public boolean hasRemaining() {
            return pos < end;
        }

        public Object read() {
            if (pos >= end) {
                throw new IllegalArgumentException("CBOR 数据不完整");
            }
            int initial = data[pos++] & 0xff;
            int major = initial >> 5;
            int ai = initial & 0x1f;

            if (major == 7) {
                return readSimple(ai);
            }

            long value;
            boolean indefinite = false;
            if (ai < 24) {
                value = ai;
            } else if (ai == 24) {
                ensure(1);
                value = data[pos++] & 0xffL;
            } else if (ai == 25) {
                value = readUnsigned(2);
            } else if (ai == 26) {
                value = readUnsigned(4);
            } else if (ai == 27) {
                value = readUnsigned(8);
            } else if (ai == 31) {
                value = 0;
                indefinite = true;
            } else {
                throw new IllegalArgumentException("无效的 CBOR 长度编码: " + ai);
            }

            switch (major) {
                case 0:
                    return value;
                case 1:
                    return -1L - value;
                case 2:
                    return readBytes(value, indefinite);
                case 3:
                    return readText(value, indefinite);
                case 4:
                    return readArray(value, indefinite);
                case 5:
                    return readMap(value, indefinite);
                case 6:
                    // 标签：忽略并返回被标记的值
                    return read();
                default:
                    throw new IllegalArgumentException("不支持的 CBOR 主类型: " + major);
            }
        }

        private Object readSimple(int ai) {
            switch (ai) {
                case 20:
                    return Boolean.FALSE;
                case 21:
                    return Boolean.TRUE;
                case 22:
                case 23:
                    return null;
                case 24:
                    ensure(1);
                    return data[pos++] & 0xff;
                case 25:
                    return halfToDouble((int) readUnsigned(2));
                case 26:
                    return (double) Float.intBitsToFloat((int) readUnsigned(4));
                case 27:
                    return Double.longBitsToDouble(readUnsigned(8));
                case 31:
                    return BREAK;
                default:
                    throw new IllegalArgumentException("不支持的 CBOR 简单值: " + ai);
            }
        }

        private byte[] readBytes(long len, boolean indefinite) {
            if (indefinite) {
                ByteArrayOutputStream out = new ByteArrayOutputStream();
                while (true) {
                    Object chunk = read();
                    if (chunk == BREAK) {
                        break;
                    }
                    if (!(chunk instanceof byte[] bytes)) {
                        throw new IllegalArgumentException("CBOR 不定长度字节串块类型错误");
                    }
                    out.write(bytes, 0, bytes.length);
                }
                return out.toByteArray();
            }
            int length = checkedLength(len);
            ensure(length);
            byte[] result = new byte[length];
            System.arraycopy(data, pos, result, 0, length);
            pos += length;
            return result;
        }

        private String readText(long len, boolean indefinite) {
            if (indefinite) {
                StringBuilder sb = new StringBuilder();
                while (true) {
                    Object chunk = read();
                    if (chunk == BREAK) {
                        break;
                    }
                    if (!(chunk instanceof String str)) {
                        throw new IllegalArgumentException("CBOR 不定长度文本串块类型错误");
                    }
                    sb.append(str);
                }
                return sb.toString();
            }
            int length = checkedLength(len);
            ensure(length);
            String result = new String(data, pos, length, StandardCharsets.UTF_8);
            pos += length;
            return result;
        }

        private List<Object> readArray(long len, boolean indefinite) {
            List<Object> list = new ArrayList<>();
            if (indefinite) {
                while (true) {
                    Object item = read();
                    if (item == BREAK) {
                        break;
                    }
                    list.add(item);
                }
                return list;
            }
            int length = checkedLength(len);
            for (int i = 0; i < length; i++) {
                list.add(read());
            }
            return list;
        }

        private Map<Object, Object> readMap(long len, boolean indefinite) {
            Map<Object, Object> map = new LinkedHashMap<>();
            if (indefinite) {
                while (true) {
                    Object key = read();
                    if (key == BREAK) {
                        break;
                    }
                    map.put(key, read());
                }
                return map;
            }
            int length = checkedLength(len);
            for (int i = 0; i < length; i++) {
                Object key = read();
                if (key == BREAK) {
                    break;
                }
                map.put(key, read());
            }
            return map;
        }

        private long readUnsigned(int bytes) {
            ensure(bytes);
            long value = 0;
            for (int i = 0; i < bytes; i++) {
                value = (value << 8) | (data[pos++] & 0xffL);
            }
            return value;
        }

        private void ensure(int count) {
            if (count < 0 || pos + count > end) {
                throw new IllegalArgumentException("CBOR 数据不完整");
            }
        }

        private int checkedLength(long len) {
            if (len < 0 || len > Integer.MAX_VALUE) {
                throw new IllegalArgumentException("CBOR 长度过大");
            }
            return (int) len;
        }

        private static double halfToDouble(int half) {
            int sign = (half >> 15) & 0x1;
            int exp = (half >> 10) & 0x1f;
            int mant = half & 0x3ff;
            double value;
            if (exp == 0) {
                value = Math.scalb((double) mant, -24);
            } else if (exp != 31) {
                value = Math.scalb((double) (mant + 1024), exp - 25);
            } else {
                value = mant == 0 ? Double.POSITIVE_INFINITY : Double.NaN;
            }
            return sign == 0 ? value : -value;
        }
    }

    /**
     * 解码单条 CBOR 数据
     */
    public static Object decode(byte[] data) {
        return new Reader(data, 0).read();
    }
}
