MKSHELL=rc
GOEXPERIMENT=runtimesecret
CONFIG_DIR=`{a=($XDG_CONFIG_HOME $home/.config); echo $a(1)}
UNIT=$CONFIG_DIR/systemd/user/factotum-keyring.service

all:V:
	go build

install:V: $UNIT
	go install

$UNIT: systemd/factotum-keyring.service
	cp $prereq $target
