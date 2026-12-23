package casa.atalaya;

import android.content.Context;
import android.webkit.WebResourceRequest;
import android.webkit.WebResourceResponse;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.URL;
import java.nio.file.Files;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.HashMap;
import java.util.Map;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;

/**
 * El programa de Grafana, guardado en el móvil. Con un certificado propio, Android no guarda nada de lo que baja y cada
 * apertura lo descargaría entero. Solo entran los ficheros con su huella en el nombre, que nunca cambian; los datos, jamás.
 */
final class Despensa {
    private static final long CABE = 80L << 20;
    private final File sitio;
    private final Vinculo suyo;
    private final SSLContext solo;                      // solo habla con la clave vinculada

    Despensa(Context c, Vinculo suyo) throws GeneralSecurityException {
        this.sitio = carpeta(c);
        this.suyo = suyo;
        solo = SSLContext.getInstance("TLS");
        solo.init(null, new TrustManager[] {new X509TrustManager() {
            @Override public void checkServerTrusted(X509Certificate[] cadena, String tipo) throws CertificateException {
                if (!Servidor.clave(cadena[0]).equals(suyo.clave)) throw new CertificateException("otra clave");
            }
            @Override public void checkClientTrusted(X509Certificate[] cadena, String tipo) throws CertificateException { throw new CertificateException(); }
            @Override public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
        }}, null);
        long ocupa = 0;
        File[] hay = sitio.listFiles();
        for (File f : hay == null ? new File[0] : hay) ocupa += f.length();
        if (ocupa > CABE) vaciar(c);
        sitio.mkdirs();
    }

    static void vaciar(Context c) {
        File[] hay = carpeta(c).listFiles();
        for (File f : hay == null ? new File[0] : hay) f.delete();
    }

    private static File carpeta(Context c) { return new File(c.getCacheDir(), "grafana"); }

    /** null: que lo pida la página como siempre. */
    WebResourceResponse dar(WebResourceRequest r) {
        String url = r.getUrl().toString();
        if (!r.getMethod().equals("GET") || r.getRequestHeaders().containsKey("Range") || !Reglas.eterno(suyo.casa, url)) return null;
        try {
            File f = new File(sitio, Reglas.base64(MessageDigest.getInstance("SHA-256").digest(url.getBytes("UTF-8"))));
            byte[] todo = f.isFile() ? Files.readAllBytes(f.toPath()) : bajar(url, f);
            Map<String, String> dice = new HashMap<>();
            dice.put("Cache-Control", "max-age=31536000, immutable");
            dice.put("Access-Control-Allow-Origin", suyo.casa.substring(0, suyo.casa.length() - 1));
            return new WebResourceResponse(Reglas.tipo(url), url.endsWith(".js") || url.endsWith(".css") ? "utf-8" : null, 200, "OK", dice, new ByteArrayInputStream(todo));
        } catch (IOException | GeneralSecurityException | RuntimeException e) {
            return null;
        }
    }

    private byte[] bajar(String url, File f) throws IOException {
        HttpsURLConnection c = (HttpsURLConnection) new URL(url).openConnection();
        c.setSSLSocketFactory(solo.getSocketFactory());
        c.setHostnameVerifier((nombre, sesion) -> true);        // la clave ya dice quién es; el nombre no añade nada
        c.setInstanceFollowRedirects(false);
        c.setConnectTimeout(8000);
        c.setReadTimeout(20000);
        try {
            if (c.getResponseCode() != 200) throw new IOException("no está");
            ByteArrayOutputStream todo = new ByteArrayOutputStream();
            byte[] trozo = new byte[16384];
            try (InputStream de = c.getInputStream()) {
                for (int n; (n = de.read(trozo)) > 0; ) todo.write(trozo, 0, n);
            }
            File medio = File.createTempFile("medio", null, sitio);
            try (FileOutputStream a = new FileOutputStream(medio)) { todo.writeTo(a); }
            if (!medio.renameTo(f)) medio.delete();
            return todo.toByteArray();
        } finally {
            c.disconnect();
        }
    }
}
