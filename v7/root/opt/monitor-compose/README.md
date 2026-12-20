# Monitoring 7
Entra en la consola como root y ejecuta monitoring para retomar la guía.
El auxiliar de Proxmox se obtiene de la plantilla original en el paso 4.
Revisa su huella en el manual. El acceso a Grafana se limita a la LAN de
gestión y las redes autorizadas. Para diagnóstico usa grafana-estado,
journalctl -u grafana-inicial y journalctl -u infra-guard.service.
No compartas runtime ni paquetes de agente. Un informe antiguo puede
indicar pérdida de conectividad. Comprueba el firewall y el puerto 9443.
La retirada se hace desde el nodo para CT locales. Los equipos externos
requieren retirada local y revocación en el menú de Monitoring.
