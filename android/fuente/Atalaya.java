package casa.atalaya;

import android.app.Activity;
import android.content.ActivityNotFoundException;
import android.content.Intent;
import android.graphics.Bitmap;
import android.net.Uri;
import android.net.http.SslCertificate;
import android.net.http.SslError;
import android.os.Build;
import android.os.Bundle;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.webkit.CookieManager;
import android.webkit.RenderProcessGoneDetail;
import android.webkit.SslErrorHandler;
import android.webkit.WebChromeClient;
import android.webkit.WebResourceError;
import android.webkit.WebResourceRequest;
import android.webkit.WebResourceResponse;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.Button;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.TextView;
import java.io.ByteArrayInputStream;
import java.security.GeneralSecurityException;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;

/** Atalaya a pantalla completa: solo el servidor vinculado. Lo demás se abre en el navegador. */
public class Atalaya extends Activity {
    static final String OLVIDAR = "casa.atalaya.OLVIDAR";
    private static final int LENTO = 12000;           // sin respuesta en este tiempo, se dice y se deja reintentar

    private Vinculo suyo;
    private Despensa despensa;
    private WebView web;
    private View cortina;
    private TextView titulo, detalle;
    private Button otra, cual;
    private int turno;                                // una comprobación que llega tarde no abre nada
    private boolean fallo, tarde;                     // tarde: aún no ha fallado, pero ya se ha avisado
    private boolean olvidando;
    private String pendiente;                         // lo que se quería abrir cuando falló
    private final Runnable lento = () -> { avisar(Reglas.SIN_RED, pendiente); tarde = true; };

    @Override protected void onCreate(Bundle guardado) {
        super.onCreate(guardado);
        suyo = Vinculo.leer(this);
        if (suyo == null) {
            vincular();
            return;
        }
        FrameLayout raiz = new FrameLayout(this);
        raiz.setBackgroundColor(Pantalla.FONDO);
        cortina = cortina();
        try {
            web = new WebView(this);
        } catch (RuntimeException e) {                // sin el visor de Android, o mientras se actualiza
            titulo.setText("Falta el visor web de Android");
            detalle.setText("Instala o actualiza «Android System WebView» en Google Play y vuelve a abrir Atalaya.");
            otra.setOnClickListener(v -> recreate());
            cual.setVisibility(View.GONE);
            raiz.addView(cortina, new FrameLayout.LayoutParams(-1, -1));
            Pantalla.ajustar(this, raiz);
            setContentView(raiz);
            return;
        }
        preparar(web);
        raiz.addView(web, new FrameLayout.LayoutParams(-1, -1));
        raiz.addView(cortina, new FrameLayout.LayoutParams(-1, -1));
        Pantalla.ajustar(this, raiz);
        setContentView(raiz);
        if (OLVIDAR.equals(getIntent().getAction()) && guardado == null) olvidar();
        else abrir(suyo.casa + "d/infra-movil?kiosk");
    }

    @Override protected void onNewIntent(Intent i) {
        super.onNewIntent(i);
        if (OLVIDAR.equals(i.getAction()) && web != null) olvidar();
        else if (web == null || Vinculo.leer(this) == null) vincular();
    }

    private void vincular() {
        startActivity(new Intent(this, Vincular.class));
        finish();
    }

    private void preparar(WebView w) {
        w.setBackgroundColor(Pantalla.FONDO);
        w.setOverScrollMode(View.OVER_SCROLL_NEVER);
        w.clearSslPreferences();                      // en cada inicio se vuelve a mirar la clave
        try {
            despensa = suyo.publico ? null : new Despensa(this, suyo);
        } catch (GeneralSecurityException e) {
            despensa = null;                          // sin ella va más lento, nada más
        }
        WebSettings s = w.getSettings();
        s.setJavaScriptEnabled(true);
        s.setDomStorageEnabled(true);
        s.setAllowFileAccess(false);
        s.setAllowContentAccess(false);
        s.setTextZoom(100);
        s.setUserAgentString(s.getUserAgentString() + " AtalayaApp");     // la vista de móvil enseña «Servidor vinculado»
        w.setWebChromeClient(new WebChromeClient());
        w.setWebViewClient(new WebViewClient() {
            @Override public boolean shouldOverrideUrlLoading(WebView v, WebResourceRequest r) {
                String url = r.getUrl().toString(), va = Reglas.destino(suyo.casa, url);
                if (va.equals("DENTRO")) return false;
                if (!r.isForMainFrame() || !r.hasGesture()) return true;
                if (va.equals("FUERA")) salir(url);
                else if (url.equals("atalaya:servidor")) startActivity(new Intent(Atalaya.this, Vincular.class));
                return true;
            }

            @Override public WebResourceResponse shouldInterceptRequest(WebView v, WebResourceRequest r) {
                return despensa == null ? null : despensa.dar(r);
            }

            @Override public void onPageStarted(WebView v, String url, Bitmap icono) { if (!olvidando) pendiente = url; }

            // Grafana cambia de pantalla sin cargar otra página: «Reintentar» vuelve a la que se estaba viendo.
            @Override public void doUpdateVisitedHistory(WebView v, String url, boolean otraVez) {
                if (!olvidando && Reglas.destino(suyo.casa, url).equals("DENTRO")) pendiente = url;
            }

            @Override public void onPageFinished(WebView v, String url) {
                CookieManager.getInstance().flush();  // la sesión, a disco ya: el sistema puede cerrar la app sin avisar
                if (olvidando) olvidado();
            }

            @Override public void onPageCommitVisible(WebView v, String url) {
                if (olvidando || fallo && !tarde) return;
                fallo = tarde = false;
                v.removeCallbacks(lento);
                cortina.setVisibility(View.GONE);
            }

            @Override public void onReceivedError(WebView v, WebResourceRequest r, WebResourceError e) {
                if (r.isForMainFrame()) avisar(Reglas.SIN_RED, r.getUrl().toString());
            }

            @Override public void onReceivedHttpError(WebView v, WebResourceRequest r, WebResourceResponse e) {
                if (r.isForMainFrame()) avisar(e.getStatusCode(), r.getUrl().toString());
            }

            // Con certificado propio, cada conexión pasa por aquí: sigue solo si es la clave vinculada.
            @Override public void onReceivedSslError(WebView v, SslErrorHandler h, SslError e) {
                String clave = clave(e.getCertificate());
                boolean caducado = e.hasError(SslError.SSL_EXPIRED) || e.hasError(SslError.SSL_NOTYETVALID) || e.hasError(SslError.SSL_DATE_INVALID);
                int que = Reglas.certificado(suyo.casa, e.getUrl(), suyo.publico, suyo.clave, clave, caducado);
                if (que == Reglas.BIEN) h.proceed();
                else {
                    h.cancel();
                    if (que != Reglas.CALLAR) avisar(que, pendiente);
                }
            }

            @Override public boolean onRenderProcessGone(WebView v, RenderProcessGoneDetail d) {
                recreate();
                return true;
            }
        });
    }

    private static String clave(SslCertificate c) {
        try {
            X509Certificate x = Build.VERSION.SDK_INT >= 29 ? c.getX509Certificate() : null;
            byte[] suelto = x == null ? SslCertificate.saveState(c).getByteArray("x509-certificate") : null;
            if (suelto != null) x = (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(new ByteArrayInputStream(suelto));
            return x == null ? "" : Servidor.clave(x);
        } catch (CertificateException e) {
            return "";
        }
    }

    /** Antes de cada apertura se comprueba quién contesta. Hasta entonces no sale ni una cookie. */
    private void abrir(String url) {
        int mio = ++turno;
        fallo = tarde = false;
        pendiente = url;
        titulo.setText("Abriendo " + suyo.nombre + "…");
        detalle.setText("");
        otra.setVisibility(View.INVISIBLE);
        cual.setVisibility(View.INVISIBLE);
        cortina.setVisibility(View.VISIBLE);
        web.removeCallbacks(lento);
        web.postDelayed(lento, LENTO);
        Servidor.mirar(suyo.casa, v -> Reglas.juzgar(suyo.publico, suyo.clave, v.publico, v.clave, v.caducado), v -> {
            if (mio != turno || isDestroyed() || olvidando) return;
            if (v.veredicto == Reglas.BIEN) web.loadUrl(url);
            else avisar(v.veredicto, url);
        });
    }

    private void avisar(int codigo, String url) {
        if (olvidando) { olvidado(); return; }
        if (fallo && !tarde) return;                  // el primero es el que explica lo que pasa
        fallo = true;
        tarde = false;
        web.removeCallbacks(lento);
        if (codigo < 0) web.stopLoading();
        if (Reglas.destino(suyo.casa, url).equals("DENTRO")) pendiente = url;
        String[] aviso = Reglas.aviso(codigo);
        titulo.setText(aviso[0]);
        detalle.setText(aviso[1]);
        otra.setVisibility(View.VISIBLE);
        cual.setVisibility(View.VISIBLE);
        cortina.setVisibility(View.VISIBLE);
    }

    // --- desvincular: primero se cierra la sesión en Grafana; si no contesta, se borra igual -------------
    private void olvidar() {
        olvidando = true;
        int mio = ++turno;
        web.removeCallbacks(lento);
        titulo.setText("Desvinculando…");
        detalle.setText("");
        otra.setVisibility(View.INVISIBLE);
        cual.setVisibility(View.INVISIBLE);
        cortina.setVisibility(View.VISIBLE);
        web.postDelayed(this::olvidado, 6000);
        Servidor.mirar(suyo.casa, v -> Reglas.juzgar(suyo.publico, suyo.clave, v.publico, v.clave, v.caducado), v -> {
            if (mio != turno || isDestroyed()) return;
            if (v.veredicto == Reglas.BIEN) web.loadUrl(suyo.casa + "logout"); else olvidado();
        });
    }

    private void olvidado() {
        if (!olvidando || isFinishing()) return;
        turno++;
        web.stopLoading();
        Vinculo.borrar(this, web);
        vincular();
    }

    private void salir(String url) {
        try {
            startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse(url)).addCategory(Intent.CATEGORY_BROWSABLE));
        } catch (ActivityNotFoundException e) {
            // sin navegador no hay dónde abrirlo
        }
    }

    // El faro, lo que pasa y «Reintentar». Tapa la página mientras no haya nada que ver en ella.
    private View cortina() {
        LinearLayout c = Pantalla.columna(this);
        c.setGravity(Gravity.CENTER);
        c.setBackgroundColor(Pantalla.FONDO);
        c.setClickable(true);
        c.setPadding(Pantalla.dp(this, 32), 0, Pantalla.dp(this, 32), 0);
        c.addView(Pantalla.faro(this, 72));
        c.addView(titulo = Pantalla.titulo(this, "", 22));
        titulo.setTextSize(20);
        c.addView(detalle = Pantalla.texto(this, "", 15, Pantalla.SUAVE, 8));
        c.addView(otra = Pantalla.boton(this, "Reintentar", true, 24, () -> abrir(pendiente)));
        c.addView(cual = Pantalla.boton(this, "Servidor vinculado", false, 12, () -> startActivity(new Intent(this, Vincular.class))));
        for (Button b : new Button[] {otra, cual}) b.getLayoutParams().width = Pantalla.dp(this, 240);
        return c;
    }

    @Override public void onBackPressed() {
        if (web != null && !fallo && web.canGoBack()) web.goBack(); else moveTaskToBack(true);
    }

    // Al volver, por ejemplo tras activar la VPN, se reintenta solo.
    @Override protected void onResume() {
        super.onResume();
        if (web == null) return;
        web.onResume();
        if (fallo && !olvidando) abrir(pendiente);
    }

    @Override protected void onPause() {
        if (web != null) {
            CookieManager.getInstance().flush();
            web.onPause();
        }
        super.onPause();
    }

    @Override protected void onDestroy() {
        if (web != null) {
            web.removeCallbacks(lento);
            ((ViewGroup) web.getParent()).removeView(web);
            web.destroy();
        }
        super.onDestroy();
    }
}
