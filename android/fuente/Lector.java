package casa.atalaya;

import android.content.Context;
import android.graphics.Bitmap;
import android.graphics.BitmapFactory;
import android.net.Uri;
import com.google.zxing.BinaryBitmap;
import com.google.zxing.DecodeHintType;
import com.google.zxing.LuminanceSource;
import com.google.zxing.RGBLuminanceSource;
import com.google.zxing.ReaderException;
import com.google.zxing.common.GlobalHistogramBinarizer;
import com.google.zxing.common.HybridBinarizer;
import com.google.zxing.qrcode.QRCodeReader;
import java.io.IOException;
import java.io.InputStream;
import java.util.Collections;

/** Encuentra un QR y dice su texto. Todo ocurre en el móvil. */
final class Lector {
    private static final int LADO = 1600;

    private Lector() {}

    static String qr(LuminanceSource de) {
        for (BinaryBitmap b : new BinaryBitmap[] {new BinaryBitmap(new HybridBinarizer(de)), new BinaryBitmap(new GlobalHistogramBinarizer(de))}) {
            try {
                return new QRCodeReader().decode(b, Collections.singletonMap(DecodeHintType.TRY_HARDER, true)).getText();
            } catch (ReaderException e) {
                // con el otro método, o en la imagen siguiente
            }
        }
        return null;
    }

    static String imagen(Context c, Uri cual) {
        try {
            BitmapFactory.Options o = new BitmapFactory.Options();
            o.inJustDecodeBounds = true;
            abrir(c, cual, o);
            o.inJustDecodeBounds = false;
            for (o.inSampleSize = 1; Math.max(o.outWidth, o.outHeight) / o.inSampleSize > LADO; ) o.inSampleSize *= 2;
            Bitmap b = abrir(c, cual, o);
            if (b == null) return null;
            int[] puntos = new int[b.getWidth() * b.getHeight()];
            b.getPixels(puntos, 0, b.getWidth(), 0, 0, b.getWidth(), b.getHeight());
            LuminanceSource l = new RGBLuminanceSource(b.getWidth(), b.getHeight(), puntos);
            String dice = qr(l);
            return dice != null ? dice : qr(l.invert());
        } catch (IOException | SecurityException e) {
            return null;
        }
    }

    private static Bitmap abrir(Context c, Uri cual, BitmapFactory.Options o) throws IOException {
        try (InputStream de = c.getContentResolver().openInputStream(cual)) {
            return de == null ? null : BitmapFactory.decodeStream(de, null, o);
        }
    }
}
