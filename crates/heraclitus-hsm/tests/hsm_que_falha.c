/* Um módulo PKCS#11 que passa tudo ao que estiver em HSM_REAL, até existir o
 * ficheiro HSM_FALHA. Aí fecha as sessões, como um equipamento que se desliga, e
 * responde com o erro que o ficheiro disser, em decimal. */
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>

typedef unsigned long rv;
/* A lista de funções: a versão, e depois cada uma na posição que a norma lhe dá. */
typedef struct {
    unsigned char versao[2];
    void *f[68];
} lista;
enum { ABRIR = 12, FECHAR_TODAS = 14, PROCURAR = 26, ASSINAR = 42 };

static lista falso, *real;
static rv ultimo_slot;

static rv falha(void) {
    rv v = 0;
    const char *p = getenv("HSM_FALHA");
    FILE *f = p ? fopen(p, "r") : NULL;
    if (!f) return 0;
    if (fscanf(f, "%lu", &v) != 1) v = 0x30;
    fclose(f);
    return v;
}

static rv abrir(rv slot, rv m, void *a, void *n, rv *s) {
    rv e = falha();
    ultimo_slot = slot;
    return e ? e : ((rv(*)(rv, rv, void *, void *, rv *))real->f[ABRIR])(slot, m, a, n, s);
}
static rv procurar(rv s, void *t, rv n) {
    rv e = falha();
    return e ? e : ((rv(*)(rv, void *, rv))real->f[PROCURAR])(s, t, n);
}
static rv assinar(rv s, void *m, rv k) {
    rv e = falha();
    if (!e) return ((rv(*)(rv, void *, rv))real->f[ASSINAR])(s, m, k);
    ((rv(*)(rv))real->f[FECHAR_TODAS])(ultimo_slot);
    return e;
}

rv C_GetFunctionList(lista **o) {
    if (!real) {
        void *h = dlopen(getenv("HSM_REAL"), RTLD_NOW);
        rv (*g)(lista **) = h ? (rv(*)(lista **))dlsym(h, "C_GetFunctionList") : NULL;
        if (!g || g(&real)) return 5;
        falso = *real;
        falso.f[ABRIR] = abrir;
        falso.f[PROCURAR] = procurar;
        falso.f[ASSINAR] = assinar;
    }
    *o = &falso;
    return 0;
}
