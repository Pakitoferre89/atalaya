package casa.atalaya;

import android.content.Context;
import android.content.SharedPreferences;
import android.webkit.CookieManager;
import android.webkit.WebStorage;
import android.webkit.WebView;

/** El servidor de esta app. Vive en su espacio privado, sin copias de seguridad, y no guarda ninguna contraseña. */
final class Vinculo {
    final String casa, nombre, clave;
    final boolean publico;

    Vinculo(String casa, String nombre, String clave, boolean publico) {
        this.casa = casa;
        this.nombre = nombre;
        this.clave = clave;
        this.publico = publico;
    }

    static Vinculo leer(Context c) {
        SharedPreferences p = notas(c);
        String casa = p.getString("casa", null);
        return casa == null ? null : new Vinculo(casa, p.getString("nombre", ""), p.getString("clave", ""), p.getBoolean("publico", false));
    }

    void guardar(Context c) {
        notas(c).edit().putString("casa", casa).putString("nombre", nombre).putString("clave", clave).putBoolean("publico", publico).commit();
    }

    /** Fuera todo: sesión, páginas guardadas y dirección. */
    static void borrar(Context c, WebView w) {
        w.clearCache(true);
        w.clearHistory();
        w.clearFormData();
        w.clearSslPreferences();
        WebStorage.getInstance().deleteAllData();
        CookieManager.getInstance().removeAllCookies(null);
        CookieManager.getInstance().flush();
        Despensa.vaciar(c);
        notas(c).edit().clear().commit();
    }

    private static SharedPreferences notas(Context c) { return c.getSharedPreferences("vinculo", Context.MODE_PRIVATE); }
}
