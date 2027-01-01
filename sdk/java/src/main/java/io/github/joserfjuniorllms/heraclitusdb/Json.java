// SPDX-License-Identifier: Apache-2.0
package io.github.joserfjuniorllms.heraclitusdb;

import java.math.BigDecimal;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * JSON sem dependências: {@code Map<String, Object>}, {@code List<Object>}, {@code String},
 * {@code Long}, {@code BigInteger}, {@code Double}, {@code Boolean} e {@code null}.
 */
public final class Json {
    private static final int FUNDO = 200;

    private final String s;
    private int i;

    private Json(String s) {
        this.s = s;
    }

    public static Object parse(String texto) {
        Json j = new Json(texto);
        Object v = j.valor(0);
        j.espacos();
        if (j.i != texto.length()) {
            throw j.mau("texto a mais");
        }
        return v;
    }

    private IllegalArgumentException mau(String porque) {
        return new IllegalArgumentException("JSON inválido no carácter " + i + ": " + porque);
    }

    private void espacos() {
        while (i < s.length() && " \t\r\n".indexOf(s.charAt(i)) >= 0) {
            i++;
        }
    }

    private char ver() {
        if (i >= s.length()) {
            throw mau("acabou cedo");
        }
        return s.charAt(i);
    }

    private boolean se(char c) {
        espacos();
        if (i < s.length() && s.charAt(i) == c) {
            i++;
            return true;
        }
        return false;
    }

    private void exigir(char c) {
        if (!se(c)) {
            throw mau("falta '" + c + "'");
        }
    }

    private Object palavra(String p, Object v) {
        if (!s.startsWith(p, i)) {
            throw mau("valor desconhecido");
        }
        i += p.length();
        return v;
    }

    private Object valor(int nivel) {
        if (nivel > FUNDO) {
            throw mau("fundo demais");
        }
        espacos();
        switch (ver()) {
            case '{': {
                i++;
                Map<String, Object> m = new LinkedHashMap<>();
                if (se('}')) {
                    return m;
                }
                do {
                    espacos();
                    String k = texto();
                    exigir(':');
                    m.put(k, valor(nivel + 1));
                } while (se(','));
                exigir('}');
                return m;
            }
            case '[': {
                i++;
                List<Object> l = new ArrayList<>();
                if (se(']')) {
                    return l;
                }
                do {
                    l.add(valor(nivel + 1));
                } while (se(','));
                exigir(']');
                return l;
            }
            case '"':
                return texto();
            case 't':
                return palavra("true", true);
            case 'f':
                return palavra("false", false);
            case 'n':
                return palavra("null", null);
            default:
                return numero();
        }
    }

    private Object numero() {
        int de = i;
        boolean inteiro = true;
        while (i < s.length() && "+-0123456789.eE".indexOf(s.charAt(i)) >= 0) {
            inteiro &= ".eE".indexOf(s.charAt(i++)) < 0;
        }
        String n = s.substring(de, i);
        try {
            if (!inteiro) {
                return Double.valueOf(n);
            }
            return n.length() < 19 ? (Object) Long.valueOf(n) : curto(new BigInteger(n));
        } catch (NumberFormatException e) {
            i = de;
            throw mau("número ilegível");
        }
    }

    private static Object curto(BigInteger n) {
        return n.bitLength() < 64 ? (Object) n.longValue() : n;
    }

    private String texto() {
        if (ver() != '"') {
            throw mau("falta um texto");
        }
        i++;
        StringBuilder b = new StringBuilder();
        while (true) {
            char c = ver();
            i++;
            if (c == '"') {
                return b.toString();
            }
            if (c != '\\') {
                b.append(c);
                continue;
            }
            c = ver();
            i++;
            int k = "\"\\/bfnrt".indexOf(c);
            if (k >= 0) {
                b.append("\"\\/\b\f\n\r\t".charAt(k));
            } else if (c == 'u' && i + 4 <= s.length()) {
                try {
                    b.append((char) Integer.parseInt(s.substring(i, i + 4), 16));
                } catch (NumberFormatException e) {
                    throw mau("\\u ilegível");
                }
                i += 4;
            } else {
                throw mau("fuga desconhecida");
            }
        }
    }

    public static String stringify(Object v) {
        StringBuilder b = new StringBuilder();
        escrever(v, b);
        return b.toString();
    }

    private static void escrever(Object v, StringBuilder b) {
        if (v == null || v instanceof Boolean || v instanceof Integer || v instanceof Long
                || v instanceof Short || v instanceof Byte || v instanceof BigInteger || v instanceof BigDecimal) {
            b.append(v);
        } else if (v instanceof Number) {
            double d = ((Number) v).doubleValue();
            if (Double.isNaN(d) || Double.isInfinite(d)) {
                throw new IllegalArgumentException("o JSON não tem " + d);
            }
            b.append(v);
        } else if (v instanceof Map) {
            b.append('{');
            String sep = "";
            for (Map.Entry<?, ?> e : ((Map<?, ?>) v).entrySet()) {
                b.append(sep);
                citar(String.valueOf(e.getKey()), b);
                b.append(':');
                escrever(e.getValue(), b);
                sep = ",";
            }
            b.append('}');
        } else if (v instanceof Iterable) {
            b.append('[');
            for (Iterator<?> it = ((Iterable<?>) v).iterator(); it.hasNext(); ) {
                escrever(it.next(), b);
                if (it.hasNext()) {
                    b.append(',');
                }
            }
            b.append(']');
        } else {
            citar(v.toString(), b);
        }
    }

    private static void citar(String s, StringBuilder b) {
        b.append('"');
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '"' || c == '\\') {
                b.append('\\').append(c);
            } else if (c < ' ') {
                b.append(String.format("\\u%04x", (int) c));
            } else {
                b.append(c);
            }
        }
        b.append('"');
    }
}
