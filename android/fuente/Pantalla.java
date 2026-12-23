package casa.atalaya;

import android.app.Activity;
import android.content.Context;
import android.graphics.Insets;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.RippleDrawable;
import android.content.res.ColorStateList;
import android.os.Build;
import android.view.Gravity;
import android.view.View;
import android.view.WindowInsets;
import android.widget.Button;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.TextView;

/** Las piezas con las que se dibujan las pantallas: los colores, la letra y los botones de Atalaya. */
final class Pantalla {
    static final int FONDO = 0xFF080E1C, TARJETA = 0xFF111C38, BORDE = 0xFF26355F, TINTA = 0xFFF2F6FD, SUAVE = 0xFF9FB0CC,
        AZUL = 0xFF2563EB, BIEN = 0xFF2FD08A, MAL = 0xFFF0555D, AMBAR = 0xFFFFB454;

    private Pantalla() {}

    static int dp(Context c, float n) { return Math.round(n * c.getResources().getDisplayMetrics().density); }

    /** Desde Android 11 la app ocupa toda la pantalla: se aparta de la hora, de los gestos y del teclado. */
    static void ajustar(Activity a, View raiz) {
        if (Build.VERSION.SDK_INT < 30) return;
        a.getWindow().setDecorFitsSystemWindows(false);
        raiz.setOnApplyWindowInsetsListener((v, i) -> {
            Insets m = i.getInsets(WindowInsets.Type.systemBars() | WindowInsets.Type.displayCutout() | WindowInsets.Type.ime());
            v.setPadding(m.left, m.top, m.right, m.bottom);
            return WindowInsets.CONSUMED;
        });
    }

    static LinearLayout columna(Context c) {
        LinearLayout l = new LinearLayout(c);
        l.setOrientation(LinearLayout.VERTICAL);
        l.setGravity(Gravity.CENTER_HORIZONTAL);
        return l;
    }

    static View faro(Context c, int lado) {
        ImageView f = new ImageView(c);
        f.setImageResource(R.drawable.faro);
        f.setLayoutParams(new LinearLayout.LayoutParams(dp(c, lado), dp(c, lado)));
        return f;
    }

    static TextView texto(Context c, String dice, int sp, int color, int arriba) {
        TextView t = new TextView(c);
        t.setText(dice);
        t.setTextSize(sp);
        t.setTextColor(color);
        t.setGravity(Gravity.CENTER);
        t.setTypeface(c.getResources().getFont(R.font.inter));
        t.setLineSpacing(0, 1.15f);
        t.setLayoutParams(hueco(c, -1, -2, arriba));
        return t;
    }

    static TextView titulo(Context c, String dice, int arriba) {
        TextView t = texto(c, dice, 24, TINTA, arriba);
        t.setTypeface(negrita(c));
        if (Build.VERSION.SDK_INT >= 28) t.setAccessibilityHeading(true);
        return t;
    }

    static Typeface negrita(Context c) { return c.getResources().getFont(R.font.inter_negrita); }

    static Button boton(Context c, String dice, boolean principal, int arriba, Runnable hace) {
        Button b = new Button(c);
        b.setText(dice);
        b.setAllCaps(false);
        b.setTextSize(16);
        b.setTypeface(negrita(c));
        b.setTextColor(principal ? 0xFFFFFFFF : TINTA);
        b.setStateListAnimator(null);
        b.setMinHeight(dp(c, 52));
        b.setBackground(new RippleDrawable(ColorStateList.valueOf(0x33FFFFFF), caja(c, principal ? AZUL : TARJETA, principal ? 0 : BORDE, 14), null));
        b.setPadding(dp(c, 20), dp(c, 12), dp(c, 20), dp(c, 12));
        b.setLayoutParams(hueco(c, -1, -2, arriba));
        b.setOnClickListener(v -> hace.run());
        return b;
    }

    static GradientDrawable caja(Context c, int color, int borde, int radio) {
        GradientDrawable g = new GradientDrawable();
        g.setColor(color);
        g.setCornerRadius(dp(c, radio));
        if (borde != 0) g.setStroke(dp(c, 1), borde);
        return g;
    }

    static LinearLayout.LayoutParams hueco(Context c, int ancho, int alto, int arriba) {
        LinearLayout.LayoutParams p = new LinearLayout.LayoutParams(ancho, alto);
        p.topMargin = dp(c, arriba);
        return p;
    }
}
