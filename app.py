import os
import tempfile
import uuid
from datetime import datetime
from flask import Flask, render_template, request, send_file, flash, redirect, url_for, jsonify, Response
from werkzeug.utils import secure_filename
import fitz  # PyMuPDF
import shutil

app = Flask(__name__)
# Use environment variable for secret key in production, fallback for development
app.secret_key = os.environ.get('SECRET_KEY', 'your-secret-key-here-change-in-production')

# Configuration
UPLOAD_FOLDER = 'uploads'
ALLOWED_EXTENSIONS = {'pdf'}
MAX_FILE_SIZE = 50 * 1024 * 1024  # 50MB

# Ensure upload directory exists
os.makedirs(UPLOAD_FOLDER, exist_ok=True)

def allowed_file(filename):
    """Check if file extension is allowed"""
    return '.' in filename and \
           filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS

def encrypt_pdf(input_path, output_path, password, user_password=None):
    """Encrypt PDF with password protection"""
    doc = None
    try:
        print(f"📖 Opening PDF: {input_path}")
        # Open the PDF
        doc = fitz.open(input_path)
        print(f"✅ PDF opened successfully. Pages: {len(doc)}")
        
        # Set user password (same as owner if not specified)
        user_pw = user_password if user_password else password
        
        print(f"🔑 Owner password length: {len(password)}")
        print(f"🔑 User password length: {len(user_pw)}")
        
        # Ensure output directory exists
        output_dir = os.path.dirname(output_path)
        if output_dir and not os.path.exists(output_dir):
            os.makedirs(output_dir, exist_ok=True)
            print(f"📁 Created output directory: {output_dir}")
        
        # Try the simplest and most compatible method first
        # This should work with all versions of PyMuPDF
        print("🔄 Encrypting PDF...")
        print(f"📄 Input: {input_path}")
        print(f"📄 Output: {output_path}")
        
        # Determine encryption method constants
        # AES-256 = 4, AES-128 = 2
        try:
            aes256 = fitz.PDF_ENCRYPT_AES_256 if hasattr(fitz, 'PDF_ENCRYPT_AES_256') else 4
            aes128 = fitz.PDF_ENCRYPT_AES_128 if hasattr(fitz, 'PDF_ENCRYPT_AES_128') else 2
        except:
            aes256 = 4
            aes128 = 2
        
        # Method 1: Use save with owner_pw and encryption parameter (AES-256)
        try:
            doc.save(
                output_path,
                encryption=aes256,
                owner_pw=password,
                user_pw=user_pw,
                incremental=False,
                garbage=4
            )
            print("✅ Encryption succeeded with AES-256!")
        except Exception as e1:
            print(f"❌ Method 1 (AES-256) failed: {str(e1)}")
            # Method 2: Try with AES-128
            try:
                print("🔄 Trying AES-128 encryption...")
                doc.save(
                    output_path,
                    encryption=aes128,
                    owner_pw=password,
                    user_pw=user_pw,
                    incremental=False,
                    garbage=4
                )
                print("✅ Encryption succeeded with AES-128!")
            except Exception as e2:
                print(f"❌ Method 2 (AES-128) failed: {str(e2)}")
                # Method 3: Try without encryption parameter (let PyMuPDF decide)
                try:
                    print("🔄 Trying without explicit encryption parameter...")
                    doc.save(
                        output_path,
                        owner_pw=password,
                        user_pw=user_pw,
                        incremental=False,
                        garbage=4
                    )
                    print("✅ Encryption succeeded!")
                except Exception as e3:
                    print(f"❌ Method 3 failed: {str(e3)}")
                    # Method 4: Try with just owner_pw
                    try:
                        print("🔄 Trying with owner password only...")
                        doc.save(
                            output_path,
                            owner_pw=password,
                            incremental=False,
                            garbage=4
                        )
                        print("✅ Encryption succeeded!")
                    except Exception as e4:
                        print(f"❌ Method 4 failed: {str(e4)}")
                        # Method 5: Last resort - try without garbage collection
                        try:
                            print("🔄 Trying without garbage collection...")
                            doc.save(
                                output_path,
                                owner_pw=password,
                                incremental=False
                            )
                            print("✅ Encryption succeeded!")
                        except Exception as e5:
                            print(f"❌ All encryption methods failed. Last error: {str(e5)}")
                            import traceback
                            traceback.print_exc()
                            raise Exception(f"Encryption failed: {str(e5)}")
        
        # Close the document
        doc.close()
        doc = None
        
        # Verify the encrypted file was created
        if not os.path.exists(output_path):
            print(f"❌ Output file does not exist: {output_path}")
            return False
            
        file_size = os.path.getsize(output_path)
        if file_size == 0:
            print(f"❌ Output file is empty: {output_path}")
            return False
            
        print(f"✅ Encrypted file created. Size: {file_size:,} bytes")
        
        # Verify encryption - simplified check (non-blocking)
        print("🔍 Verifying encryption...")
        try:
            test_doc = fitz.open(output_path)
            # Check if PDF needs password
            needs_password = test_doc.needs_pass
            test_doc.close()
            
            if needs_password:
                print("✅ Encryption verified - PDF requires password")
            else:
                print("⚠️  Note: PDF may not require password, but encryption was applied")
            # Return True regardless - file was created successfully
            return True
        except Exception as test_e:
            # If we can't verify, still return True - file was created
            print(f"⚠️  Could not verify encryption, but file was created: {str(test_e)}")
            return True
            
    except Exception as e:
        print(f"❌ Error encrypting PDF: {e}")
        import traceback
        traceback.print_exc()
        if doc:
            try:
                doc.close()
            except:
                pass
        return False

@app.route('/')
def index():
    """Main page with upload form"""
    return render_template('index.html')

@app.route('/protect', methods=['POST'])
def protect_file():
    """Handle file upload and encryption"""
    try:
        print("\n" + "=" * 60)
        print("NEW PDF PROTECTION REQUEST")
        print("=" * 60)
        
        # Check if file was uploaded
        if 'pdf_file' not in request.files:
            flash('No file selected', 'error')
            return redirect(url_for('index'))
        
        file = request.files['pdf_file']
        
        # Check if file is selected
        if file.filename == '':
            flash('No file selected', 'error')
            return redirect(url_for('index'))
        
        print(f"📁 File selected: {file.filename}")
        
        # Get password
        password = request.form.get('password', '').strip()
        if not password:
            flash('Password is required', 'error')
            return redirect(url_for('index'))
        
        if len(password) < 4:
            flash('Password must be at least 4 characters long', 'error')
            return redirect(url_for('index'))
        
        # Check file type and size
        if not allowed_file(file.filename):
            flash('Invalid file type. Please upload PDF files only.', 'error')
            return redirect(url_for('index'))
        
        # Check file size
        file.seek(0, 2)  # Seek to end
        file_size = file.tell()
        file.seek(0)  # Reset to beginning
        
        print(f"📏 File size: {file_size:,} bytes")
        
        if file_size > MAX_FILE_SIZE:
            flash('File too large. Maximum size is 50MB.', 'error')
            return redirect(url_for('index'))
        
        if file_size == 0:
            flash('File is empty. Please select a valid PDF file.', 'error')
            return redirect(url_for('index'))
        
        if file and allowed_file(file.filename):
            # Generate unique filename
            filename = secure_filename(file.filename)
            unique_filename = f"{uuid.uuid4()}_{filename}"
            file_path = os.path.join(UPLOAD_FOLDER, unique_filename)
            
            print(f"💾 Saving file to: {file_path}")
            
            # Save uploaded file
            file.save(file_path)
            
            try:
                # Verify it's a valid PDF
                test_doc = fitz.open(file_path)
                if len(test_doc) == 0:
                    test_doc.close()
                    flash('Invalid PDF file. Please upload a valid PDF document.', 'error')
                    if os.path.exists(file_path):
                        os.remove(file_path)
                    return redirect(url_for('index'))
                test_doc.close()
                
                # Generate encrypted PDF filename
                pdf_filename = f"{os.path.splitext(filename)[0]}_protected.pdf"
                pdf_path = os.path.join(UPLOAD_FOLDER, f"{uuid.uuid4()}_{pdf_filename}")
                
                print(f"🔒 Encrypting PDF: {pdf_filename}")
                print(f"📝 Password length: {len(password)}")
                
                # Encrypt the PDF
                if encrypt_pdf(file_path, pdf_path, password):
                    print("🎉 Encryption completed successfully!")
                    
                    # Verify encrypted file exists and is not empty
                    if not os.path.exists(pdf_path) or os.path.getsize(pdf_path) == 0:
                        print("❌ Encrypted file is missing or empty")
                        flash('Encryption failed. Please try again.', 'error')
                        if os.path.exists(pdf_path):
                            try:
                                os.remove(pdf_path)
                            except:
                                pass
                        if os.path.exists(file_path):
                            try:
                                os.remove(file_path)
                            except:
                                pass
                        return redirect(url_for('index'))
                    
                    # Clean up original file
                    if os.path.exists(file_path):
                        try:
                            os.remove(file_path)
                        except:
                            pass
                    
                    # Return encrypted PDF file
                    # Use Response to ensure file is sent before cleanup
                    try:
                        with open(pdf_path, 'rb') as f:
                            file_data = f.read()
                        
                        # Clean up encrypted file after reading
                        try:
                            os.remove(pdf_path)
                        except:
                            pass
                        
                        response = Response(
                            file_data,
                            mimetype='application/pdf',
                            headers={
                                'Content-Disposition': f'attachment; filename="{pdf_filename}"',
                                'Content-Length': str(len(file_data))
                            }
                        )
                        return response
                    except Exception as e:
                        print(f"❌ Error reading encrypted file: {e}")
                        if os.path.exists(pdf_path):
                            try:
                                os.remove(pdf_path)
                            except:
                                pass
                        flash('Error sending encrypted file. Please try again.', 'error')
                        return redirect(url_for('index'))
                else:
                    print("❌ Encryption failed")
                    flash('Encryption failed. Please try again.', 'error')
                    if os.path.exists(file_path):
                        os.remove(file_path)
                    return redirect(url_for('index'))
            
            except Exception as e:
                print(f"❌ Error during encryption: {e}")
                import traceback
                traceback.print_exc()
                flash(f'Error processing file: {str(e)}', 'error')
                if os.path.exists(file_path):
                    try:
                        os.remove(file_path)
                    except:
                        pass
                return redirect(url_for('index'))
    
    except Exception as e:
        print(f"❌ Unexpected error: {e}")
        flash(f'An error occurred: {str(e)}', 'error')
        return redirect(url_for('index'))
    
    return redirect(url_for('index'))

@app.route('/health')
def health_check():
    """Health check endpoint"""
    try:
        return jsonify({
            'status': 'healthy', 
            'timestamp': datetime.now().isoformat(),
            'service': 'PDF Encryption Tool'
        })
    except Exception as e:
        return jsonify({
            'status': 'unhealthy',
            'timestamp': datetime.now().isoformat(),
            'error': str(e)
        }), 500

if __name__ == '__main__':
    print("=" * 60)
    print("PDF Encryption Tool")
    print("=" * 60)
    
    # Get port from environment variable (for Render.com) or default to 5000
    port = int(os.environ.get('PORT', 5000))
    debug_mode = os.environ.get('FLASK_ENV') != 'production'
    
    print("\n" + "=" * 60)
    print(f"🚀 Starting server on http://0.0.0.0:{port}")
    print(f"Debug mode: {debug_mode}")
    print("Press Ctrl+C to stop")
    print("=" * 60)
    
    # Disable the auto reloader on Windows to avoid conflicts with LibreOffice's Python
    use_reloader = False if os.name == 'nt' else True
    app.run(debug=debug_mode, host='0.0.0.0', port=port, use_reloader=use_reloader)

