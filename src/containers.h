#pragma once

#include <mutex>
#include <stdexcept>
#include <vector>

//Custom linked-node container utilities
template<typename T>
struct Node {
    T val;
    Node* next;
    Node(const T& v) : val(v), next(nullptr) {}
};

//Stack<T>
template<typename T>
class Stack {
private:
    Node<T>* head;
    std::mutex m;
public:
    Stack(): head(nullptr) {}
    Stack(const Stack&) = delete;
    Stack& operator=(const Stack&) = delete;
    ~Stack() {
        while (head) { Node<T>* tmp = head; head = head->next; delete tmp; }
    }
    void push(const T& v) {
        std::lock_guard<std::mutex> lg(m);
        Node<T>* n = new Node<T>(v);
        n->next = head;
        head = n;
    }
    bool empty() {
        std::lock_guard<std::mutex> lg(m);
        return head == nullptr;
    }
    T pop() {
        std::lock_guard<std::mutex> lg(m);
        if (!head) throw std::runtime_error("Stack underflow");
        Node<T>* n = head;
        head = head->next;
        T v = n->val;
        delete n;
        return v;
    }
    T top() {
        std::lock_guard<std::mutex> lg(m);
        if (!head) throw std::runtime_error("Stack empty");
        return head->val;
    }
    // Return a snapshot of elements from top->bottom for inspection.
    std::vector<T> snapshot() {
        std::lock_guard<std::mutex> lg(m);
        std::vector<T> out;
        Node<T>* cur = head;
        while (cur) { out.push_back(cur->val); cur = cur->next; }
        return out;
    }
};

//Queue<T>
template<typename T>
class Queue {
private:
    Node<T>* head;
    Node<T>* tail;
    std::mutex m;
public:
    Queue(): head(nullptr), tail(nullptr) {}
    Queue(const Queue&) = delete;
    Queue& operator=(const Queue&) = delete;
    ~Queue() {
        while (head) { Node<T>* tmp = head; head = head->next; delete tmp; }
    }
    void enqueue(const T& v) {
        std::lock_guard<std::mutex> lg(m);
        Node<T>* n = new Node<T>(v);
        if (!tail) { head = tail = n; return; }
        tail->next = n;
        tail = n;
    }
    bool try_dequeue(T& out) {
        std::lock_guard<std::mutex> lg(m);
        if (!head) return false;
        Node<T>* n = head;
        head = head->next;
        if (!head) tail = nullptr;
        out = n->val;
        delete n;
        return true;
    }
    bool empty() {
        std::lock_guard<std::mutex> lg(m);
        return head == nullptr;
    }
    bool peek(T& out) {
        std::lock_guard<std::mutex> lg(m);
        if (!head) return false;
        out = head->val;
        return true;
    }
    // Non-atomic snapshot useful for display
    std::vector<T> snapshot() {
        std::lock_guard<std::mutex> lg(m);
        std::vector<T> v;
        Node<T>* cur = head;
        while (cur) { v.push_back(cur->val); cur = cur->next; }
        return v;
    }
};
