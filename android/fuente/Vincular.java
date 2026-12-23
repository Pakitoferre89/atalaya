package casa.atalaya;

import android.Manifest;
import android.app.Activity;
import android.content.ActivityNotFoundException;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.os.Build;
import android.os.Bundle;
import android.provider.MediaStore;
import android.text.InputType;
import android.view.Gravity;
import android.view.ViewGroup;
import android.view.inputmethod.EditorInfo;
import android.view.inputmethod.InputMethodManager;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.ScrollView;
import android.widget.TextView;

/** La primera vez: a qué servidor se conecta la app y cómo se comprueba que es el tuyo. También, para cambiarlo. */
public class Vincular extends Activity {
    private static final int CAMARA = 1, IMAGEN = 2, PERMISO = 3;

    private LinearLayout hoja;
    private Runnable atras;                             // adónde vuelve «atrás»; null: sale
    private int turno;                                  // una respuesta que llega tarde no cambia de pantalla

    @Override protected void onCreate(Bundle guardado) {
        super.onCreate(guardado);
        hoja = Pantalla.columna(this);
        hoja.setGravity(Gravity.CENTER);
        hoja.setPadding(Pantalla.dp(this, 28), Pantalla.dp(this, 28), Pantalla.dp(this, 28), Pantalla.dp(this, 28));
        ScrollView rollo = new ScrollView(this);
        rollo.setFillViewport(true);
        rollo.setDefaultFocusHighlightEnabled(false);
        FrameLayout centro = new FrameLayout(this);
        // En una tableta, la columna no se estira de lado a lado.
        int ancho = Math.min(getResources().getDisplayMetrics().widthPixels, Pantalla.dp(this, 480));
        centro.addView(hoja, new FrameLayout.LayoutParams(ancho, -1, Gravity.CENTER));
        rollo.addView(centro, new ViewGroup.LayoutParams(-1, -1));
        FrameLayout raiz = new FrameLayout(this);
        raiz.setBackgroundColor(Pantalla.FONDO);
        raiz.addView(rollo, new FrameLayout.LayoutParams(-1, -1));
        Pantalla.ajustar(this, raiz);
        setContentView(raiz);
        empezar();
    }

    @Override protected void onNewIntent(Intent i) {
        super.onNewIntent(i);
        setIntent(i);
        empezar();
    }

    private void empezar() {
        if (Vinculo.leer(this) != null) servidor(); else bienvenida();
    }

    private void limpia(Runnable vuelve) {
        // el teclado no se cierra solo y taparía los botones de la pantalla siguiente
        getSystemService(InputMethodManager.class).hideSoftInputFromWindow(getWindow().getDecorView().getWindowToken(), 0);
        turno++;
        atras = vuelve;
        hoja.removeAllViews();
    }

    // --- pantallas -------------------------------------------------------------------------
    private void bienvenida() {
        limpia(null);
        hoja.addView(Pantalla.faro(this, 96));
        TextView t = Pantalla.titulo(this, "Atalaya", 24);
        t.setTextSize(30);
        hoja.addView(t);
        hoja.addView(Pantalla.texto(this, "Los paneles de tu servidor, en el móvil.\nVincúlalo una vez y listo.", 16, Pantalla.SUAVE, 8));
        hoja.addView(Pantalla.boton(this, "Escanear código QR", true, 40, this::escanear));
        hoja.addView(Pantalla.boton(this, "Elegir una imagen con el QR", false, 12, this::elegir));
        hoja.addView(Pantalla.boton(this, "Configuración manual", false, 12, () -> manual("")));
        hoja.addView(Pantalla.texto(this, "El QR sale al terminar la instalación, con «atalaya app» en tu servidor y escribiendo /app en Telegram.", 14, Pantalla.SUAVE, 24));
        hoja.addView(Pantalla.texto(this, "Versión " + version(), 13, Pantalla.SUAVE, 24));
    }

    private void manual(String escrito) {
        limpia(this::bienvenida);
        hoja.addView(Pantalla.titulo(this, "Configuración manual", 0));
        hoja.addView(Pantalla.texto(this, "La dirección con la que abres Grafana en tu red.", 16, Pantalla.SUAVE, 8));
        EditText campo = new EditText(this);
        campo.setText(escrito);
        campo.setHint("192.0.2.10 o atalaya.ejemplo.org");
        campo.setContentDescription("Dirección del servidor");
        campo.setTextSize(17);
        campo.setTextColor(Pantalla.TINTA);
        campo.setHintTextColor(0xFF7D8DAC);
        campo.setSingleLine(true);
        campo.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_URI);
        campo.setImeOptions(EditorInfo.IME_ACTION_GO | EditorInfo.IME_FLAG_NO_EXTRACT_UI);
        campo.setBackground(Pantalla.caja(this, Pantalla.TARJETA, Pantalla.BORDE, 14));
        campo.setPadding(Pantalla.dp(this, 16), Pantalla.dp(this, 14), Pantalla.dp(this, 16), Pantalla.dp(this, 14));
        campo.setLayoutParams(Pantalla.hueco(this, -1, -2, 24));
        TextView mal = Pantalla.texto(this, "", 14, Pantalla.MAL, 8);
        Runnable sigue = () -> {
            String casa = Reglas.direccion(campo.getText().toString());
            if (casa == null) mal.setText("Escribe una IP o un nombre. Solo se admite https.");
            else conectar(casa, "Atalaya", "", () -> manual(campo.getText().toString()));
        };
        campo.setOnEditorActionListener((v, accion, tecla) -> { sigue.run(); return true; });
        hoja.addView(campo);
        hoja.addView(mal);
        hoja.addView(Pantalla.boton(this, "Conectar", true, 16, sigue));
        hoja.addView(Pantalla.boton(this, "Volver", false, 12, this::bienvenida));
    }

    private void conectar(String casa, String nombre, String huella, Runnable vuelve) {
        limpia(vuelve);
        int mio = turno;
        ProgressBar rueda = new ProgressBar(this);
        rueda.setLayoutParams(new LinearLayout.LayoutParams(Pantalla.dp(this, 48), Pantalla.dp(this, 48)));
        hoja.addView(rueda);
        hoja.addView(Pantalla.titulo(this, "Conectando…", 20));
        hoja.addView(Pantalla.texto(this, sitio(casa) + "\nComprobando quién contesta.", 16, Pantalla.SUAVE, 8));
        Servidor.mirar(casa, v -> Reglas.primera(huella, v.clave, v.caducado), v -> {
            if (mio != turno || isDestroyed()) return;
            if (v.veredicto != Reglas.BIEN) falla(Reglas.aviso(v.veredicto), casa, nombre, huella, vuelve);
            else if (!v.grafana) falla(new String[] {"Contesta, pero no es Atalaya", "En esa dirección hay otra cosa. Mira que sea la misma con la que abres Grafana."}, casa, nombre, huella, vuelve);
            else confirmar(casa, nombre, v, vuelve);
        });
    }

    private void falla(String[] aviso, String casa, String nombre, String huella, Runnable vuelve) {
        limpia(vuelve);
        hoja.addView(Pantalla.faro(this, 72));
        hoja.addView(Pantalla.titulo(this, aviso[0], 22));
        hoja.addView(Pantalla.texto(this, aviso[1], 16, Pantalla.SUAVE, 8));
        hoja.addView(Pantalla.boton(this, "Reintentar", true, 32, () -> conectar(casa, nombre, huella, vuelve)));
        hoja.addView(Pantalla.boton(this, "Volver", false, 12, vuelve));
    }

    /** El código sale de la clave que presenta el servidor. Se compara con el que dice él mismo, no con el del QR. */
    private void confirmar(String casa, String nombre, Servidor.Visto v, Runnable vuelve) {
        limpia(vuelve);
        hoja.addView(Pantalla.titulo(this, v.publico ? "¿Vincular este servidor?" : "¿Es tu servidor?", 0));
        LinearLayout ficha = Pantalla.columna(this);
        ficha.setBackground(Pantalla.caja(this, Pantalla.TARJETA, Pantalla.BORDE, 18));
        ficha.setPadding(Pantalla.dp(this, 20), Pantalla.dp(this, 20), Pantalla.dp(this, 20), Pantalla.dp(this, 20));
        ficha.setLayoutParams(Pantalla.hueco(this, -1, -2, 20));
        TextView n = Pantalla.texto(this, nombre, 18, Pantalla.TINTA, 0);
        n.setTypeface(Pantalla.negrita(this));
        ficha.addView(n);
        ficha.addView(Pantalla.texto(this, sitio(casa), 15, Pantalla.SUAVE, 4));
        TextView codigo = Pantalla.texto(this, v.corto, 24, Pantalla.AMBAR, 18);
        codigo.setTypeface(Pantalla.negrita(this));
        codigo.setLetterSpacing(0.06f);
        codigo.setContentDescription("Código del servidor: " + v.corto.replace("", " ").trim());
        ficha.addView(codigo);
        hoja.addView(ficha);
        hoja.addView(Pantalla.texto(this, v.publico
            ? "Su certificado lo firma una autoridad reconocida, como el de cualquier web. No hace falta comparar el código."
            : "En la consola de tu servidor escribe «atalaya app». El código tiene que ser el mismo.\n\nNo lo compares con el que venga junto al QR: si alguien cambiara el QR, cambiaría también ese.", 15, Pantalla.SUAVE, 16));
        hoja.addView(Pantalla.boton(this, v.publico ? "Vincular" : "Es el mismo código", true, 24, () -> {
            new Vinculo(casa, nombre, v.clave, v.publico).guardar(this);
            startActivity(new Intent(this, Atalaya.class).addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP));
            finish();
        }));
        hoja.addView(Pantalla.boton(this, v.publico ? "Cancelar" : "No coincide", false, 12, () -> {
            if (v.publico) { bienvenida(); return; }
            falla(new String[] {"No lo vincules", "Quien contesta en " + sitio(casa) + " no es tu servidor, o el código es antiguo. Prueba desde tu red de casa."}, casa, nombre, "", this::bienvenida);
        }));
    }

    private void servidor() {
        Vinculo suyo = Vinculo.leer(this);
        limpia(null);
        hoja.addView(Pantalla.faro(this, 72));
        hoja.addView(Pantalla.titulo(this, suyo.nombre, 20));
        hoja.addView(Pantalla.texto(this, sitio(suyo.casa) + "\n" + (suyo.publico ? "Certificado público" : "Certificado propio, con su clave comprobada") + "\nVersión " + version(), 15, Pantalla.SUAVE, 8));
        hoja.addView(Pantalla.boton(this, "Volver a los paneles", true, 32, () -> { startActivity(new Intent(this, Atalaya.class)); finish(); }));
        hoja.addView(Pantalla.boton(this, "Cambiar de servidor", false, 12, () -> seguro("Cambiar de servidor")));
        hoja.addView(Pantalla.boton(this, "Desvincular", false, 12, () -> seguro("Desvincular")));
    }

    private void seguro(String que) {
        limpia(this::servidor);
        hoja.addView(Pantalla.titulo(this, "¿" + que + "?", 0));
        hoja.addView(Pantalla.texto(this, "Se cierra tu sesión y se borran de este móvil la dirección, las cookies y las páginas guardadas. En el servidor no cambia nada.", 16, Pantalla.SUAVE, 8));
        hoja.addView(Pantalla.boton(this, que, true, 28, this::desvincular));
        hoja.addView(Pantalla.boton(this, "Cancelar", false, 12, this::servidor));
    }

    /** Lo hace la pantalla de los paneles: es la que tiene la sesión abierta. */
    private void desvincular() {
        startActivity(new Intent(this, Atalaya.class).setAction(Atalaya.OLVIDAR).addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP | Intent.FLAG_ACTIVITY_SINGLE_TOP));
        finish();
    }

    // --- el QR -------------------------------------------------------------------------------
    private void escanear() {
        if (checkSelfPermission(Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED) startActivityForResult(new Intent(this, Escaner.class), CAMARA);
        else requestPermissions(new String[] {Manifest.permission.CAMERA}, PERMISO);
    }

    @Override public void onRequestPermissionsResult(int que, String[] cuales, int[] como) {
        if (que != PERMISO || como.length == 0) return;
        if (como[0] == PackageManager.PERMISSION_GRANTED) escanear();
        else sinQr("Sin permiso para la cámara", "Puedes elegir una imagen con el QR o escribir la dirección. El permiso se cambia en los ajustes de Android.");
    }

    // Con el selector del sistema: la app no pide permiso para ver tus fotos.
    private void elegir() {
        try {
            startActivityForResult(Build.VERSION.SDK_INT >= 33 ? new Intent(MediaStore.ACTION_PICK_IMAGES)
                : new Intent(Intent.ACTION_GET_CONTENT).setType("image/*").addCategory(Intent.CATEGORY_OPENABLE), IMAGEN);
        } catch (ActivityNotFoundException e) {
            sinQr("No hay con qué elegir la imagen", "Escanea el QR con la cámara o escribe la dirección.");
        }
    }

    @Override protected void onActivityResult(int que, int como, Intent trae) {
        super.onActivityResult(que, como, trae);
        if (como != RESULT_OK || trae == null) return;
        leido(que == CAMARA ? trae.getStringExtra("texto") : trae.getData() == null ? null : Lector.imagen(this, trae.getData()));
    }

    private void leido(String texto) {
        String[] qr = Reglas.leer(texto);
        if (qr != null) conectar(qr[0], qr[1], qr[2], this::bienvenida);
        else if (texto == null) sinQr("No encuentro ningún QR", "Prueba con una imagen más nítida, con el código entero.");
        else sinQr("Ese QR no es de Atalaya", "Usa el que sale con «atalaya app» en tu servidor o con /app en Telegram.");
    }

    private void sinQr(String titulo, String detalle) {
        limpia(this::bienvenida);
        hoja.addView(Pantalla.faro(this, 72));
        hoja.addView(Pantalla.titulo(this, titulo, 22));
        hoja.addView(Pantalla.texto(this, detalle, 16, Pantalla.SUAVE, 8));
        hoja.addView(Pantalla.boton(this, "Volver", true, 32, this::bienvenida));
    }

    // --- lo demás ------------------------------------------------------------------------------
    static String sitio(String casa) { return casa.substring(8, casa.length() - 1); }

    private String version() {
        try {
            return getPackageManager().getPackageInfo(getPackageName(), 0).versionName;
        } catch (PackageManager.NameNotFoundException e) {
            return "";
        }
    }

    @Override public void onBackPressed() { if (atras != null) atras.run(); else super.onBackPressed(); }
}
