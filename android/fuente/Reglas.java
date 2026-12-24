package casa.atalaya;

import java.io.ByteArrayOutputStream;
import java.io.UnsupportedEncodingException;
import java.net.URLDecoder;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Lo que decide la app, sin nada de Android para poder probarlo en cualquier equipo. */
public final class Reglas {
    public static final int CERTIFICADO = -1, SIN_RED = 0, CADUCADO = -2, CAMBIO = -3, AJENO = -4, BIEN = 1, CALLAR = 2;
    private static final Pattern WEB = Pattern.compile("(https?)://([^/?#\\\\]+)(?:[/?#\\\\].*)?", Pattern.CASE_INSENSITIVE | Pattern.DOTALL);
    private static final Pattern SITIO = Pattern.compile("(?i)(?:https://)?((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(?::(\\d{1,5}))?/?");
    private static final Pattern QR = Pattern.compile("atalaya:1\\?((?:[dnk]=[\\w.%+~*-]*&?)+)");
    private static final String LETRAS = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";      // sin I, L, O ni U: no se confunden al leerlas
    private static final String BASE64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

    private Reglas() {}

    // --- vincular --------------------------------------------------------------------------
    /** Lo que se escribe a mano, como dirección completa: https://servidor[:puerto]/. Si no vale, null. */
    public static String direccion(String escrita) {
        Matcher m = SITIO.matcher(escrita == null ? "" : escrita.trim());
        if (!m.matches()) return null;
        String sitio = m.group(1).toLowerCase(Locale.ROOT), puerto = m.group(2);
        if (sitio.matches("[\\d.]+") && !sitio.matches("((25[0-5]|2[0-4]\\d|1?\\d?\\d)(\\.(?!$)|$)){4}")) return null;
        if (puerto != null && (Integer.parseInt(puerto) < 1 || Integer.parseInt(puerto) > 65535)) return null;
        return "https://" + sitio + (puerto == null || puerto.equals("443") ? "" : ":" + puerto) + "/";
    }

    /** Dirección, nombre y huella que lleva un QR de Atalaya; null si no es uno. La huella puede faltar («»). */
    public static String[] leer(String texto) {
        Matcher m = QR.matcher(texto == null || texto.length() > 600 ? "" : texto.trim());
        if (!m.matches()) return null;
        String[] sale = {null, "", ""};
        for (String parte : m.group(1).split("&")) {
            if (parte.isEmpty()) continue;
            int cual = "dnk".indexOf(parte.charAt(0));
            try {
                sale[cual] = URLDecoder.decode(parte.substring(2), "UTF-8");
            } catch (UnsupportedEncodingException | IllegalArgumentException e) {
                return null;
            }
        }
        sale[0] = direccion(sale[0]);
        sale[1] = nombre(sale[1]);
        return sale[0] == null || !sale[2].isEmpty() && bytes(sale[2]) == null ? null : sale;
    }

    /** Un nombre corto y sin nada raro: se enseña tal cual. */
    public static String nombre(String n) {
        String limpio = n == null ? "" : n.replaceAll("[\\p{C}\\p{Zl}\\p{Zp}]", " ").trim().replaceAll("\\s+", " ");
        return limpio.isEmpty() ? "Atalaya" : limpio.length() > 32 ? limpio.substring(0, 32) : limpio;
    }

    /** El código que se compara a ojo: sale de la clave pública que presenta el servidor, nunca del QR. */
    public static String corto(byte[] huella) {
        StringBuilder s = new StringBuilder();
        long bits = 0;
        for (int i = 0; i < 8; i++) bits = bits << 8 | huella[i] & 0xff;
        for (int i = 0; i < 12; i++) {
            if (i > 0 && i % 4 == 0) s.append('-');
            s.append(LETRAS.charAt((int) (bits >>> 59 - 5 * i) & 31));
        }
        return s.toString();
    }

    public static String base64(byte[] b) {
        StringBuilder s = new StringBuilder();
        for (int i = 0; i < b.length; i += 3) {
            int n = (b[i] & 0xff) << 16 | (i + 1 < b.length ? (b[i + 1] & 0xff) << 8 : 0) | (i + 2 < b.length ? b[i + 2] & 0xff : 0);
            for (int j = 0; j < 4 && i * 8 + j * 6 < b.length * 8; j++) s.append(BASE64.charAt(n >> 18 - 6 * j & 63));
        }
        return s.toString();
    }

    // Una huella SHA-256: 43 letras. Solo vale escrita de la única forma posible.
    private static byte[] bytes(String s) {
        ByteArrayOutputStream sale = new ByteArrayOutputStream();
        int n = 0, bits = 0;
        for (char c : s.toCharArray()) {
            int v = BASE64.indexOf(c);
            if (v < 0) return null;
            n = n << 6 | v;
            if ((bits += 6) >= 8) sale.write(n >> (bits -= 8) & 0xff);
        }
        return sale.size() == 32 && base64(sale.toByteArray()).equals(s) ? sale.toByteArray() : null;
    }

    // --- ¿es mi servidor? ---------------------------------------------------------------------
    /** Lo que se acepta depende de cómo se vinculó. Un cambio de tipo nunca pasa en silencio. */
    public static int juzgar(boolean eraPublico, String clave, boolean esPublico, String presenta, boolean caducado) {
        if (caducado) return !eraPublico && !presenta.equals(clave) ? CERTIFICADO : CADUCADO;
        if (eraPublico != esPublico) return CAMBIO;
        return eraPublico || presenta.equals(clave) ? BIEN : CERTIFICADO;
    }

    /**
     * Un certificado que el móvil no da por bueno. En tu servidor decide su clave, también en la conexión en directo de
     * Grafana (wss). CALLAR: es de otra web; no se acepta, pero tampoco dice nada de tu servidor.
     */
    public static int certificado(String casa, String url, boolean publico, String clave, String presenta, boolean caducado) {
        String web = url == null ? "" : url.replaceFirst("(?i)^wss://", "https://");
        return destino(casa, web).equals("DENTRO") ? juzgar(publico, clave, false, presenta, caducado) : CALLAR;
    }

    /** Al vincular con un QR que lleva huella, el servidor tiene que presentar esa clave. */
    public static int primera(String delQr, String presenta, boolean caducado) {
        return !delQr.isEmpty() && !delQr.equals(presenta) ? AJENO : caducado ? CADUCADO : BIEN;
    }

    // --- qué se abre ---------------------------------------------------------------------------
    /** DENTRO, si es la misma dirección de casa; FUERA, si es otra web; NADA, si no es una web. */
    public static String destino(String casa, String url) {
        String va = origen(url);
        return va == null ? "NADA" : va.equals(origen(casa)) ? "DENTRO" : "FUERA";
    }

    // Protocolo, servidor y puerto. Con usuario delante (https://casa@otro) nunca coincide con casa.
    private static String origen(String url) {
        Matcher m = WEB.matcher(url == null ? "" : url);
        if (!m.matches()) return null;
        String protocolo = m.group(1).toLowerCase(Locale.ROOT), sitio = m.group(2).toLowerCase(Locale.ROOT);
        String puerto = protocolo.equals("https") ? ":443" : ":80";
        return protocolo + "://" + (sitio.endsWith(puerto) ? sitio.substring(0, sitio.length() - puerto.length()) : sitio);
    }

    /** Un fichero del programa de Grafana con su huella en el nombre: ese contenido no cambia nunca. */
    public static boolean eterno(String casa, String url) {
        return url.startsWith(casa) && url.substring(casa.length()).matches("public/build/(?:[\\w-]+/)*[\\w.~-]*[.-][0-9a-f]{16,}\\.(?:js|css|woff2|svg|png|wasm)");
    }

    public static String tipo(String url) {
        String fin = url.substring(url.lastIndexOf('.') + 1);
        switch (fin) {
            case "js": return "text/javascript";
            case "css": return "text/css";
            case "woff2": return "font/woff2";
            case "svg": return "image/svg+xml";
            case "wasm": return "application/wasm";
            default: return "image/" + fin;
        }
    }

    /** Título y explicación de un fallo, o del código con el que contesta el servidor. */
    public static String[] aviso(int codigo) {
        switch (codigo) {
            case SIN_RED: return new String[] {"No llego a tu Atalaya", "Conéctate a la red de casa o activa tu VPN."};
            case CERTIFICADO: return new String[] {"Este no parece tu servidor", "Presenta otra clave. Si la has cambiado tú, vuelve a vincularlo. Si no, no sigas en esta red."};
            case CADUCADO: return new String[] {"El certificado ha caducado", "Renuévalo en el servidor y vuelve a probar. Mira también que la fecha del móvil sea la correcta."};
            case CAMBIO: return new String[] {"El certificado es de otro tipo", "Al vincularlo era distinto. Si lo has cambiado tú, vuelve a vincularlo. Si no, no sigas en esta red."};
            case AJENO: return new String[] {"El código no es de este servidor", "Quien contesta en esa dirección no tiene la clave del QR. Pide un código nuevo en tu servidor."};
        }
        if (codigo == 401 || codigo == 403) return new String[] {"Atalaya no te deja entrar desde esta red", "Conéctate a la red de casa o activa tu VPN."};
        if (codigo >= 500) return new String[] {"Atalaya está arrancando", "Suele tardar menos de un minuto."};
        return new String[] {"Atalaya ha contestado con un error", "Código " + codigo + "."};
    }
}
