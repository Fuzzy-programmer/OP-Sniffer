#include "mainWindow.h"
#include "ui_mainwindow.h"

MainWindow::MainWindow(QWidget *parent)
    : QMainWindow(parent)
    , ui(new Ui::MainWindow)
{
    ui->setupUi(this);

    // 🔥 Setup table
    model = new QStandardItemModel(this);

    model->setHorizontalHeaderLabels({
        "Time", "Src IP", "Dst IP",
        "Protocol", "Src Port", "Dst Port", "Length"
    });

    ui->tableView->setModel(model);

    // 🔥 Connect WebSocket
    socket.open(QUrl("ws://localhost:8080/ws"));

    connect(&socket, &QWebSocket::textMessageReceived,
            this, &MainWindow::onMessageReceived);

    // 🔥 Button connect
    connect(ui->applyButton, &QPushButton::clicked,
            this, &MainWindow::applyFilter);
}

MainWindow::~MainWindow()
{
    delete ui;
}

void MainWindow::onMessageReceived(QString message)
{
    QJsonDocument doc = QJsonDocument::fromJson(message.toUtf8());
    QJsonObject obj = doc.object();

    model->insertRow(0);

    model->setItem(0, 0, new QStandardItem(obj["timestamp"].toString()));
    model->setItem(0, 1, new QStandardItem(obj["src_ip"].toString()));
    model->setItem(0, 2, new QStandardItem(obj["dst_ip"].toString()));
    model->setItem(0, 3, new QStandardItem(obj["protocol"].toString()));
    model->setItem(0, 4, new QStandardItem(QString::number(obj["src_port"].toInt())));
    model->setItem(0, 5, new QStandardItem(QString::number(obj["dst_port"].toInt())));
    model->setItem(0, 6, new QStandardItem(QString::number(obj["length"].toInt())));

    // 🔥 Prevent UI freeze
    if (model->rowCount() > 1000) {
        model->removeRow(1000);
    }
}

void MainWindow::applyFilter()
{
    QString protocol = ui->protocolBox->currentText().toLower();
    int port = ui->portInput->text().toInt();

    QJsonObject filter;
    filter["protocol"] = protocol;
    filter["port"] = port;

    QJsonDocument doc(filter);

    socket.sendTextMessage(doc.toJson());
}
