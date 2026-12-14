PORTNAME=	unimount
DISTVERSIONPREFIX=	v
DISTVERSION=	2.0.0
CATEGORIES=	sysutils

MAINTAINER=	2023.syaiful.anwar@student.unsia.ac.id
COMMENT=	Universal Cross-OS Partition Mounter, Forensic Write-Blocker & Storage Control Center
WWW=		https://github.com/mosyan/UniMount

LICENSE=	MIT
LICENSE_FILE=	${WRKSRC}/LICENSE

FLAVORS=	gui cli
FLAVOR?=	${FLAVORS:[1]}

cli_PKGNAMESUFFIX=	-cli
cli_COMMENT=		${COMMENT} (Headless CLI/TUI/Daemon only, zero GTK)

USES=		cargo pkgconfig
USE_GITHUB=	yes
GH_ACCOUNT=	mosyan
GH_PROJECT=	UniMount

CARGO_CARGOTOML=	${WRKSRC}/bsd/Cargo.toml
CARGO_CARGOLOCK=	${WRKSRC}/bsd/Cargo.lock
CARGO_TARGET_DIR=	${WRKDIR}/target

USE_RC_SUBR=	unimountd

RUN_DEPENDS=	ntfs-3g:sysutils/fusefs-ntfs \
		fuse-ext2:sysutils/fusefs-ext2 \
		mount.exfat-fuse:sysutils/fusefs-exfat \
		bindfs:sysutils/fusefs-bindfs

.if ${FLAVOR} == gui
USES+=		gnome
USE_GNOME=	gtk30
LIB_DEPENDS+=	libwebkit2gtk-4.1.so:www/webkit2-gtk@41
PLIST_SUB+=	GUI=""
.else
PLIST_SUB+=	GUI="@comment "
.endif

post-build:
.if ${FLAVOR} == gui
	${CC} ${CFLAGS} ${WRKSRC}/bsd/helpers/unimount-bsd-webview.c \
		$$(pkg-config --cflags --libs gtk+-3.0 webkit2gtk-4.1) \
		-o ${WRKDIR}/unimount-gui
.endif

do-install:
	${INSTALL_PROGRAM} ${CARGO_TARGET_DIR}/release/unimount ${STAGEDIR}${PREFIX}/bin/unimount
	${INSTALL_PROGRAM} ${CARGO_TARGET_DIR}/release/unimountd ${STAGEDIR}${PREFIX}/sbin/unimountd
	${MKDIR} ${STAGEDIR}${PREFIX}/etc/devd
	${INSTALL_DATA} ${WRKSRC}/bsd/system/freebsd/devd/unimount.conf ${STAGEDIR}${PREFIX}/etc/devd/unimount.conf
.if ${FLAVOR} == gui
	${INSTALL_PROGRAM} ${WRKDIR}/unimount-gui ${STAGEDIR}${PREFIX}/bin/unimount-gui
	${MKDIR} ${STAGEDIR}${PREFIX}/share/applications \
		${STAGEDIR}${PREFIX}/share/icons/hicolor/scalable/places \
		${STAGEDIR}${PREFIX}/share/icons/hicolor/scalable/emblems \
		${STAGEDIR}${PREFIX}/share/icons/hicolor/256x256/apps
	${INSTALL_DATA} ${WRKSRC}/bsd/system/unimount.desktop ${STAGEDIR}${PREFIX}/share/applications/unimount.desktop
	${INSTALL_DATA} ${WRKSRC}/bsd/system/icons/unimount-disk-rw.svg ${STAGEDIR}${PREFIX}/share/icons/hicolor/scalable/places/
	${INSTALL_DATA} ${WRKSRC}/bsd/system/icons/unimount-disk-ro.svg ${STAGEDIR}${PREFIX}/share/icons/hicolor/scalable/places/
	${INSTALL_DATA} ${WRKSRC}/bsd/system/icons/emblem-unimount-rw.svg ${STAGEDIR}${PREFIX}/share/icons/hicolor/scalable/emblems/
	${INSTALL_DATA} ${WRKSRC}/bsd/system/icons/emblem-unimount-ro.svg ${STAGEDIR}${PREFIX}/share/icons/hicolor/scalable/emblems/
	${INSTALL_DATA} ${WRKSRC}/app/ui/logo.png ${STAGEDIR}${PREFIX}/share/icons/hicolor/256x256/apps/unimount.png
.endif

.include <bsd.port.mk>
