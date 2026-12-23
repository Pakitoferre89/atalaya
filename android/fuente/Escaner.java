package casa.atalaya;

import android.app.Activity;
import android.content.Intent;
import android.graphics.ImageFormat;
import android.hardware.Camera;
import android.os.Bundle;
import android.os.Handler;
import android.os.HandlerThread;
import android.view.Gravity;
import android.view.SurfaceHolder;
import android.view.SurfaceView;
import android.view.View;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import com.google.zxing.PlanarYUVLuminanceSource;
import java.io.IOException;

/** La cámara, solo mientras se busca el QR. Ninguna imagen se guarda ni sale del móvil. */
@SuppressWarnings("deprecation")                        // android.hardware.Camera vale desde Android 8 hasta hoy sin otra biblioteca
public class Escaner extends Activity implements SurfaceHolder.Callback {
    private SurfaceView vista;
    private Camera camara;
    private HandlerThread hilo;
    private Handler lee;
    private volatile boolean acabado;

    @Override protected void onCreate(Bundle guardado) {
        super.onCreate(guardado);
        FrameLayout raiz = new FrameLayout(this);
        raiz.setBackgroundColor(Pantalla.FONDO);
        vista = new SurfaceView(this);
        vista.getHolder().addCallback(this);
        raiz.addView(vista, new FrameLayout.LayoutParams(-1, -1, Gravity.CENTER));
        View marco = new View(this);
        marco.setBackground(Pantalla.caja(this, 0, 0xFFFFFFFF, 24));
        raiz.addView(marco, new FrameLayout.LayoutParams(Pantalla.dp(this, 260), Pantalla.dp(this, 260), Gravity.CENTER));
        LinearLayout pie = Pantalla.columna(this);
        pie.setBackgroundColor(0xE6080E1C);
        pie.setPadding(Pantalla.dp(this, 24), Pantalla.dp(this, 16), Pantalla.dp(this, 24), Pantalla.dp(this, 20));
        pie.addView(Pantalla.texto(this, "Apunta al QR de Atalaya", 17, Pantalla.TINTA, 0));
        pie.addView(Pantalla.boton(this, "Cancelar", false, 14, this::finish));
        raiz.addView(pie, new FrameLayout.LayoutParams(-1, -2, Gravity.BOTTOM));
        Pantalla.ajustar(this, raiz);
        setContentView(raiz);
    }

    @Override public void surfaceCreated(SurfaceHolder h) {
        hilo = new HandlerThread("qr");
        hilo.start();
        lee = new Handler(hilo.getLooper());
        try {
            int cual = trasera();
            camara = Camera.open(cual);
            Camera.CameraInfo como = new Camera.CameraInfo();
            Camera.getCameraInfo(cual, como);
            int girada = getWindowManager().getDefaultDisplay().getRotation() * 90;
            int giro = como.facing == Camera.CameraInfo.CAMERA_FACING_FRONT ? (720 - como.orientation - girada) % 360 : (como.orientation - girada + 360) % 360;
            camara.setDisplayOrientation(giro);
            Camera.Parameters p = camara.getParameters();
            p.setPreviewFormat(ImageFormat.NV21);
            Camera.Size t = tamano(p);
            p.setPreviewSize(t.width, t.height);
            if (p.getSupportedFocusModes().contains(Camera.Parameters.FOCUS_MODE_CONTINUOUS_PICTURE)) p.setFocusMode(Camera.Parameters.FOCUS_MODE_CONTINUOUS_PICTURE);
            camara.setParameters(p);
            llenar(giro % 180 == 0 ? t.width : t.height, giro % 180 == 0 ? t.height : t.width);
            camara.setPreviewDisplay(h);
            camara.startPreview();
            otra(t);
        } catch (IOException | RuntimeException e) {        // ocupada, averiada o sin cámara
            cerrar();
            setResult(RESULT_CANCELED);
            finish();
        }
    }

    private static int trasera() {
        Camera.CameraInfo i = new Camera.CameraInfo();
        for (int n = 0; n < Camera.getNumberOfCameras(); n++) {
            Camera.getCameraInfo(n, i);
            if (i.facing == Camera.CameraInfo.CAMERA_FACING_BACK) return n;
        }
        return 0;
    }

    private static Camera.Size tamano(Camera.Parameters p) {
        Camera.Size mejor = null;
        for (Camera.Size s : p.getSupportedPreviewSizes())
            if (s.width <= 1920 && (mejor == null || s.width * s.height > mejor.width * mejor.height)) mejor = s;
        return mejor != null ? mejor : p.getPreviewSize();
    }

    // Que la imagen llene la pantalla sin deformarse.
    private void llenar(int ancho, int alto) {
        View raiz = (View) vista.getParent();
        float escala = Math.max((float) raiz.getWidth() / ancho, (float) raiz.getHeight() / alto);
        vista.setLayoutParams(new FrameLayout.LayoutParams(Math.round(ancho * escala), Math.round(alto * escala), Gravity.CENTER));
    }

    private void otra(Camera.Size t) {
        if (acabado || camara == null) return;
        camara.setOneShotPreviewCallback((datos, c) -> lee.post(() -> {
            if (datos == null || acabado) return;
            String dice = Lector.qr(new PlanarYUVLuminanceSource(datos, t.width, t.height, 0, 0, t.width, t.height, false));
            runOnUiThread(() -> { if (dice == null) otra(t); else encontrado(dice); });
        }));
    }

    private void encontrado(String dice) {
        if (acabado) return;
        acabado = true;
        setResult(RESULT_OK, new Intent().putExtra("texto", dice));
        finish();
    }

    private void cerrar() {
        if (camara != null) {
            camara.setOneShotPreviewCallback(null);
            camara.stopPreview();
            camara.release();
            camara = null;
        }
        if (hilo != null) hilo.quitSafely();
    }

    @Override public void surfaceChanged(SurfaceHolder h, int formato, int ancho, int alto) {}

    @Override public void surfaceDestroyed(SurfaceHolder h) { cerrar(); }
}
